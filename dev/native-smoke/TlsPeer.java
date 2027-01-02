// SPDX-FileCopyrightText: The tik Authors
// SPDX-License-Identifier: 0BSD

import java.io.DataInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.util.StringJoiner;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * The TLS peer of dev/native-tls-smoke.sh: one loopback listener per group
 * named on the command line, which speaks TLS 1.3 and accepts that group
 * alone, and one named "hello", which only reads the ClientHello.
 *
 * <p>Usage: java TlsPeer.java KEYSTORE PASSWORD PORTS-FILE LOG-FILE GROUP…
 *
 * <p>PORTS-FILE gets a line "NAME PORT" per listener once all of them
 * listen. LOG-FILE gets "GROUP ok" or "GROUP failed REASON" per handshake
 * and "hello" with the supported_groups of each ClientHello in hex.
 */
public final class TlsPeer {
    private static final int SUPPORTED_GROUPS = 10;

    private static PrintStream log;

    public static void main(String[] args) throws Exception {
        char[] password = args[1].toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(args[0])) {
            store.load(in, password);
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        log = new PrintStream(args[3]);

        InetAddress loopback = InetAddress.getLoopbackAddress();
        StringBuilder ports = new StringBuilder();
        ServerSocket hello = new ServerSocket(0, 50, loopback);
        ports.append("hello ").append(hello.getLocalPort()).append('\n');
        accept(hello, "hello");
        for (int i = 4; i < args.length; i++) {
            SSLServerSocket server =
                (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 50, loopback);
            SSLParameters parameters = server.getSSLParameters();
            parameters.setProtocols(new String[] {"TLSv1.3"});
            parameters.setNamedGroups(new String[] {args[i]});
            server.setSSLParameters(parameters);
            ports.append(args[i]).append(' ').append(server.getLocalPort()).append('\n');
            accept(server, args[i]);
        }
        // A reader never sees a part of the list.
        Path file = Path.of(args[2]);
        Path written = Path.of(args[2] + ".tmp");
        Files.writeString(written, ports);
        Files.move(written, file, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void accept(ServerSocket server, String name) {
        new Thread(() -> {
            while (true) {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(20_000);
                    log.println(name + " " + answer(socket));
                } catch (IOException | RuntimeException e) {
                    log.println(name + " failed " + e);
                }
                log.flush();
            }
        }).start();
    }

    private static String answer(Socket socket) throws IOException {
        if (!(socket instanceof SSLSocket tls)) {
            return offeredGroups(new DataInputStream(socket.getInputStream()));
        }
        tls.startHandshake();
        // TLS 1.3 tells the server that the client refused the certificate
        // only after its own handshake ended, so the client's request has to
        // arrive before the handshake counts.
        if (tls.getInputStream().read() < 0) {
            return "failed: no request";
        }
        tls.getOutputStream().write(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes());
        tls.getOutputStream().flush();
        return "ok";
    }

    /** The supported_groups extension of the ClientHello on {@code in}. */
    private static String offeredGroups(DataInputStream in) throws IOException {
        // A large ClientHello may span several records, each with a header
        // of type, version and length.
        ByteBuffer message = ByteBuffer.allocate(1 << 17);
        int wanted = 4;
        while (message.position() < wanted) {
            in.skipNBytes(3);
            byte[] fragment = new byte[in.readUnsignedShort()];
            in.readFully(fragment);
            message.put(fragment);
            if (message.position() >= 4) {
                wanted = 4 + (message.getInt(0) & 0xffffff);
            }
        }
        message.flip();
        skip(message, 4 + 2 + 32); // header, legacy_version, random
        skip(message, message.get() & 0xff); // legacy_session_id
        skip(message, message.getShort() & 0xffff); // cipher_suites
        skip(message, message.get() & 0xff); // legacy_compression_methods
        message.getShort(); // length of the extensions
        while (message.hasRemaining()) {
            int type = message.getShort() & 0xffff;
            int length = message.getShort() & 0xffff;
            if (type == SUPPORTED_GROUPS) {
                StringJoiner groups = new StringJoiner(" ");
                for (int left = message.getShort() & 0xffff; left > 0; left -= 2) {
                    groups.add(String.format("%04x", message.getShort() & 0xffff));
                }
                return groups.toString();
            }
            skip(message, length);
        }
        return "no supported_groups";
    }

    private static void skip(ByteBuffer buffer, int bytes) {
        buffer.position(buffer.position() + bytes);
    }
}
