# Dice52-PQ Java Implementation

A Java implementation of the Dice52-PQ post-quantum ratcheting protocol.

## Requirements

- Java 17+
- Maven 3.8+

## Dependencies

- Bouncy Castle (for ML-KEM/Kyber, ML-DSA/Dilithium, Ed25519, ChaCha20-Poly1305, HKDF)
- Gson (for JSON serialization)
- JUnit 5 (for testing)

## Building

```bash
# Build the project
mvn package -DskipTests

# Or using the Makefile
make build
```

## Running the Demo

```bash
mvn exec:java

# Or using the Makefile
make demo
```

## Testing

```bash
mvn test

# Or using the Makefile
make test
```

## Usage

```java
import io.dice52.*;

// Generate key pairs
byte[][] kemKeysA = Handshake.generateKemKeypair();
byte[][] kemKeysB = Handshake.generateKemKeypair();

// Identity keys are hybrid (Dilithium3 + Ed25519): a signature needs both halves to verify
AsymmetricCipherKeyPair idKeysA = Handshake.generateIdentity();
Types.IdentityPublicKey idPubA = (Types.IdentityPublicKey) idKeysA.getPublic();
Types.IdentityPrivateKey idPrivA = (Types.IdentityPrivateKey) idKeysA.getPrivate();
AsymmetricCipherKeyPair idKeysB = Handshake.generateIdentity();
Types.IdentityPublicKey idPubB = (Types.IdentityPublicKey) idKeysB.getPublic();
Types.IdentityPrivateKey idPrivB = (Types.IdentityPrivateKey) idKeysB.getPrivate();

// Key exchange
byte[][] encapResult = Handshake.initiatorEncapsulate(kemKeysB[0]);
byte[] ssAlice = encapResult[0];
byte[] ct = encapResult[1];
byte[] ssBob = Handshake.responderDecapsulate(kemKeysB[1], ct);

// Derive session keys (second argument: optional 32-byte pre-shared key, null for none)
byte[][] keysAlice = Kdf.deriveInitialKeys(ssAlice, null);
byte[][] chainKeysAlice = Kdf.initChainKeys(keysAlice[0], keysAlice[1]);

byte[][] keysBob = Kdf.deriveInitialKeys(ssBob, null);
byte[][] chainKeysBob = Kdf.initChainKeys(keysBob[0], keysBob[1]);

// Create sessions
Session alice = new Session(
    1,                    // sessionId
    keysAlice[0],         // rk
    keysAlice[1],         // ko
    chainKeysAlice[0],    // cks
    chainKeysAlice[1],    // ckr
    kemKeysA[0],          // kemPub
    kemKeysA[1],          // kemPriv
    idPubA,               // idPub
    idPrivA,              // idPriv
    idPubB,               // peerId
    true                  // isInitiator
);

Session bob = new Session(
    1,
    keysBob[0],
    keysBob[1],
    chainKeysBob[1],      // Swapped!
    chainKeysBob[0],      // Swapped!
    kemKeysB[0],
    kemKeysB[1],
    idPubB,
    idPrivB,
    idPubA,
    false
);

// Ko enhancement (commit-reveal) must complete before the first message:
// send refuses until it has
Types.KoCommitMessage aliceCommit = alice.koStartEnhancement();
Types.KoCommitMessage bobCommit = bob.koStartEnhancement();
Types.KoRevealMessage aliceReveal = alice.koProcessCommit(bobCommit);
Types.KoRevealMessage bobReveal = bob.koProcessCommit(aliceCommit);
alice.koFinalize(bobReveal);
bob.koFinalize(aliceReveal);

// Send messages
Types.Message msg = alice.send("Hello, quantum-safe world!".getBytes());
byte[] plaintext = bob.receive(msg);
System.out.println(new String(plaintext));  // "Hello, quantum-safe world!"
```

## Warning

This is an experimental protocol implementation. Do NOT use in production systems.

