package io.dice52;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Map;

/**
 * One party of a scripted Dice52 session. It reads one JSON command per line
 * on stdin and answers each with one JSON line on stdout, so that
 * interop/run.py can run a session between two clients written in different
 * languages. The commands are described there.
 */
public class Interop {

    private static final Gson GSON = new Gson();
    private static final HexFormat HEX = HexFormat.of();

    // One party: its long-term keys, then its session
    private boolean initiator;
    private int sessionId;
    private byte[] psk;
    private Types.IdentityPublicKey idPub;
    private Types.IdentityPrivateKey idPriv;
    private MLKEMPublicKeyParameters kemPub;
    private MLKEMPrivateKeyParameters kemPriv;
    private X25519PublicKeyParameters ecdhPub;
    private X25519PrivateKeyParameters ecdhPriv;
    private Session s;

    // Byte strings travel as hex
    private static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    private static byte[] bytes(JsonObject r, String field) {
        return HEX.parseHex(r.get(field).getAsString());
    }

    // Build the session from the handshake secret (Sections 7 and 8)
    private void open(byte[] ss, Types.IdentityPublicKey peerId, X25519PublicKeyParameters peerEcdh) {
        byte[][] keys = Kdf.deriveInitialKeys(ss, psk);
        byte[][] ck = Kdf.initChainKeys(keys[0], keys[1]);
        // Responder's send = initiator's receive
        s = new Session(sessionId, keys[0], keys[1], ck[initiator ? 0 : 1], ck[initiator ? 1 : 0],
                kemPub, kemPriv, ecdhPub, ecdhPriv, peerEcdh, idPub, idPriv, peerId, initiator);
    }

    private Map<String, String> handle(JsonObject r) throws Exception {
        String cmd = r.get("cmd").getAsString();
        if (s == null && !cmd.equals("init") && !cmd.equals("handshake") && !cmd.equals("accept")) {
            throw new IllegalStateException("no session yet");
        }
        switch (cmd) {
            case "init": {
                initiator = r.get("role").getAsString().equals("initiator");
                sessionId = (int) r.get("session_id").getAsLong();
                psk = bytes(r, "psk"); // Empty: no pre-shared key
                AsymmetricCipherKeyPair id = Handshake.generateIdentity();
                idPub = (Types.IdentityPublicKey) id.getPublic();
                idPriv = (Types.IdentityPrivateKey) id.getPrivate();
                AsymmetricCipherKeyPair kem = Handshake.generateKemKeypair();
                kemPub = (MLKEMPublicKeyParameters) kem.getPublic();
                kemPriv = (MLKEMPrivateKeyParameters) kem.getPrivate();
                AsymmetricCipherKeyPair ecdh = Handshake.generateX25519Keypair();
                ecdhPub = (X25519PublicKeyParameters) ecdh.getPublic();
                ecdhPriv = (X25519PrivateKeyParameters) ecdh.getPrivate();
                return Map.of("id", hex(idPub.getEncoded()), "kem", hex(kemPub.getEncoded()),
                        "ecdh", hex(ecdhPub.getEncoded()),
                        "prekey_sig", hex(Handshake.signPrekeys(idPriv, kemPub, ecdhPub)));
            }
            case "handshake": {
                Types.IdentityPublicKey peerId = Types.IdentityPublicKey.fromEncoded(bytes(r, "peer_id"));
                X25519PublicKeyParameters peerEcdh = new X25519PublicKeyParameters(bytes(r, "ecdh"));
                Handshake.HandshakeResult hs = Handshake.initiatorHandshake(
                        new MLKEMPublicKeyParameters(Handshake.MLKEM_PARAMS, bytes(r, "kem")), peerEcdh,
                        bytes(r, "prekey_sig"), peerId, idPriv, idPub);
                open(hs.sharedSecret, peerId, peerEcdh);
                return Map.of("kyber_ct", hex(hs.message.kyberCt), "ecdh_pub", hex(hs.message.ecdhPub),
                        "sig", hex(hs.message.sig));
            }
            case "accept": {
                Types.IdentityPublicKey peerId = Types.IdentityPublicKey.fromEncoded(bytes(r, "peer_id"));
                Types.HandshakeMessage msg = new Types.HandshakeMessage(
                        bytes(r, "kyber_ct"), bytes(r, "ecdh_pub"), bytes(r, "sig"));
                byte[] ss = Handshake.responderHandshake(msg, kemPriv, kemPub, ecdhPriv, ecdhPub, peerId, idPub);
                open(ss, peerId, new X25519PublicKeyParameters(msg.ecdhPub));
                return Map.of();
            }
            case "ko_start":
                return Map.of("commit", hex(s.koStartEnhancement().commitCt));
            case "ko_commit":
                return Map.of("reveal",
                        hex(s.koProcessCommit(new Types.KoCommitMessage(bytes(r, "commit"))).revealCt));
            case "ko_finalize":
                s.koFinalize(new Types.KoRevealMessage(bytes(r, "reveal")));
                return Map.of();
            case "send": {
                Types.Message m = s.send(bytes(r, "plaintext"));
                return Map.of("header", m.header, "body", m.body);
            }
            case "receive":
                return Map.of("plaintext", hex(s.receive(
                        new Types.Message(r.get("header").getAsString(), r.get("body").getAsString()))));
            case "ratchet_init": {
                Types.RatchetMessage m = s.initiateRatchet();
                return Map.of("pub_key", hex(m.pubKey), "ecdh_pub", hex(m.ecdhPub), "sig", hex(m.sig));
            }
            case "ratchet_respond": {
                Types.RatchetMessage m = s.respondRatchet(new Types.RatchetMessage(
                        bytes(r, "pub_key"), bytes(r, "ecdh_pub"), bytes(r, "sig"), null, null));
                return Map.of("ct", hex(m.ct), "ecdh_pub", hex(m.ecdhPub), "confirm", hex(m.confirm));
            }
            case "ratchet_finalize":
                s.finalizeRatchet(new Types.RatchetMessage(
                        null, bytes(r, "ecdh_pub"), null, bytes(r, "ct"), bytes(r, "confirm")));
                return Map.of();
            case "export_psk":
                return Map.of("psk", hex(s.exportResumptionPsk()));
            default:
                throw new IllegalArgumentException("unknown command " + cmd);
        }
    }

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = System.out;
        Interop p = new Interop();
        for (String line; (line = in.readLine()) != null;) {
            Map<String, String> answer;
            try {
                answer = p.handle(GSON.fromJson(line, JsonObject.class));
            } catch (Exception e) {
                // Bouncy Castle reports malformed input with unchecked exceptions
                answer = Map.of("error", e.toString());
            }
            out.println(GSON.toJson(answer));
            out.flush();
        }
    }
}
