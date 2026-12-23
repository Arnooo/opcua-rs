// Known-answer vectors computed by node-opcua 2.197.1 (node-opcua-crypto 6.8.1) for the Rust
// ECC implementation. Output: "name = hex" lines.
import { readFileSync } from "node:fs";
import { createPrivateKey, sign } from "node:crypto";
import "node-opcua-security-ecc";
import { EphemeralEcKey, computeEccDerivedKeys, readPrivateKey } from "node-opcua-crypto";
import { SecurityPolicy, makeEccEncryptedSecret } from "node-opcua-secure-channel";

const out = [];
const put = (k, v) => out.push(`${k} = ${Buffer.from(v).toString("hex")}`);

function scalar(len, start) {
    const b = Buffer.alloc(len);
    for (let i = 0; i < len; i++) b[i] = (start + 7 * i) & 0xff;
    b[0] = 0x2a; // below the order of the curve
    return b;
}

for (const [name, curve, len, hash, sig, enc] of [
    ["p256", "prime256v1", 32, "SHA-256", 32, 16],
    ["p384", "secp384r1", 48, "SHA-384", 48, 32]
]) {
    const cs = scalar(len, 3);
    const ss = scalar(len, 101);
    const client = EphemeralEcKey.fromPrivateKey(curve, cs);
    const server = EphemeralEcKey.fromPrivateKey(curve, ss);
    put(`${name}_client_scalar`, cs);
    put(`${name}_server_scalar`, ss);
    put(`${name}_client_nonce`, client.publicKey);
    put(`${name}_server_nonce`, server.publicKey);
    const secret = client.computeSharedSecret(server.publicKey);
    if (!secret.equals(server.computeSharedSecret(client.publicKey))) throw new Error("ecdh");
    put(`${name}_shared_secret`, secret);
    for (const [mode, e, iv] of [["sign", 0, 0], ["sign_and_encrypt", enc, 16]]) {
        const { clientKeys, serverKeys } = computeEccDerivedKeys({
            sharedSecret: secret,
            clientNonce: client.publicKey,
            serverNonce: server.publicKey,
            hash,
            signingKeyLength: sig,
            encryptingKeyLength: e,
            initializationVectorLength: iv
        });
        for (const [side, k] of [["client", clientKeys], ["server", serverKeys]]) {
            put(`${name}_${mode}_${side}_signing`, k.signingKey);
            put(`${name}_${mode}_${side}_encrypting`, k.encryptingKey);
            put(`${name}_${mode}_${side}_iv`, k.initializationVector);
        }
    }
}

// ECDSA P-256 signature (r | s) by the key of client_p256_cert.der
const pem = readFileSync("client_p256_key.pem", "utf-8");
const message = Buffer.from("OPC UA ECC known answer");
put("ecdsa_message", message);
put("ecdsa_p256_signature", sign("sha256", message, { key: createPrivateKey(pem), dsaEncoding: "ieee-p1363" }));

// EccEncryptedSecret (ECC_nistP256) from the client of client_p256_cert.der to a server
// whose ephemeral key is p256_server_scalar, sender ephemeral key p256_client_scalar
const receiver = EphemeralEcKey.fromPrivateKey("prime256v1", scalar(32, 101));
const senderScalar = scalar(32, 3);
const senderKeyEstablishment = {
    name: "fixed",
    initiatorNonceLength: 64,
    responderNonceLength: 64,
    initiate() { throw new Error("unused"); },
    respond(initiatorNonce) {
        const k = EphemeralEcKey.fromPrivateKey("prime256v1", senderScalar);
        return { nonce: k.publicKey, secret: k.computeSharedSecret(initiatorNonce) };
    }
};
const nonce = Buffer.alloc(32, 0x5c);
const password = Buffer.from("correct horse battery staple", "utf-8");
const blob = await makeEccEncryptedSecret({
    securityPolicy: SecurityPolicy.ECC_nistP256,
    secret: password,
    nonce,
    receiverPublicKey: receiver.publicKey,
    signingKey: readPrivateKey("client_p256_key.pem"),
    senderKeyEstablishment,
    signingTime: new Date(Date.UTC(2026, 11, 22, 12, 0, 0))
});
put("secret_nonce", nonce);
put("secret_password", password);
put("secret_blob", blob);
console.log(out.join("\n"));
