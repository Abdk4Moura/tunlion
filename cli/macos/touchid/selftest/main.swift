// Self-test of tunlion-touchid's protocol core, run on a macOS CI runner
// (no Secure Enclave there): a software P-256 key stands in for the enclave.
// Built from ../core.swift and this file by ../build.sh selftest.
import CryptoKit
import Foundation
import LocalAuthentication

var failures = 0
func check(_ ok: Bool, _ what: String) {
    print("\(ok ? "ok  " : "FAIL") \(what)")
    if !ok { failures += 1 }
}

struct SoftwareBackend: Backend {
    func create() throws -> (sealed: Data, publicKey: Data) {
        let k = P256.Signing.PrivateKey()
        return (k.rawRepresentation, k.publicKey.x963Representation)
    }
    func key(_ sealed: Data) throws -> P256.Signing.PrivateKey {
        do { return try P256.Signing.PrivateKey(rawRepresentation: sealed) } catch {
            throw Failure(code: .keyNotUsable, message: "not a key")
        }
    }
    func sign(sealed: Data, message: Data, reason: String) throws -> (signature: Data, publicKey: Data) {
        if reason == "press cancel" {
            throw NSError(domain: "CryptoTokenKit", code: -3, userInfo: [
                NSUnderlyingErrorKey: NSError(domain: LAErrorDomain, code: LAError.Code.userCancel.rawValue),
            ])
        }
        let k = try key(sealed)
        return (try k.signature(for: message).derRepresentation, k.publicKey.x963Representation)
    }
    func publicKey(sealed: Data) throws -> Data {
        try key(sealed).publicKey.x963Representation
    }
}

func json(_ d: Data) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:]
}
func req(_ o: [String: Any]) -> Data {
    try! JSONSerialization.data(withJSONObject: o)
}
func b64(_ o: [String: Any], _ k: String) -> Data {
    Data(base64Encoded: o[k] as? String ?? "") ?? Data()
}

let soft = SoftwareBackend()
let argv0 = "tunlion-touchid"

// create, then sign, then verify the DER signature over the message.
let c = run(arguments: [argv0, "create"], stdin: req([:]), backend: soft)
check(c.code == .ok, "create answers")
let created = json(c.stdout)
let pub = b64(created, "public_key")
check(pub.count == 65 && pub.first == 0x04, "public key is x963 (65 bytes, 0x04)")
let message = Data((0..<69).map { UInt8($0) })
let s = run(arguments: [argv0, "sign"], stdin: req([
    "sealed": created["sealed"] as? String ?? "",
    "message": message.base64EncodedString(),
    "reason": "approve tag",
]), backend: soft)
check(s.code == .ok, "sign answers")
let signed = json(s.stdout)
check(b64(signed, "public_key") == pub, "sign returns the same public key")
if let pk = try? P256.Signing.PublicKey(x963Representation: pub),
   let sig = try? P256.Signing.ECDSASignature(derRepresentation: b64(signed, "signature")) {
    check(pk.isValidSignature(sig, for: message), "DER signature verifies over SHA-256(message)")
    var other = message
    other[0] ^= 1
    check(!pk.isValidSignature(sig, for: other), "signature does not verify over other bytes")
} else {
    check(false, "signature and key parse")
}
let p = run(arguments: [argv0, "public-key"], stdin: req(["sealed": created["sealed"] as? String ?? ""]), backend: soft)
check(p.code == .ok && b64(json(p.stdout), "public_key") == pub, "public-key returns the key")
let v = run(arguments: [argv0, "version"], stdin: req([:]), backend: soft)
check(json(v.stdout)["protocol"] as? Int == 1, "version is protocol 1")

// Cancel, nested under another error, is exit 2 with nothing on stdout.
let cancel = run(arguments: [argv0, "sign"], stdin: req([
    "sealed": created["sealed"] as? String ?? "", "message": "AA==", "reason": "press cancel",
]), backend: soft)
check(cancel.code == .cancelled && cancel.stdout.isEmpty, "cancel is exit 2, no answer")
check(json(cancel.stderr)["error"] as? Int == 2, "cancel reports error 2 on stderr")

// Usage errors.
let usage: [([String], Data, String)] = [
    ([argv0], req([:]), "no operation"),
    ([argv0, "sign", "extra"], req([:]), "extra argument"),
    ([argv0, "frobnicate"], req([:]), "unknown operation"),
    ([argv0, "create"], Data("not json".utf8), "request not JSON"),
    ([argv0, "create"], Data("[1]".utf8), "request not an object"),
    ([argv0, "sign"], req(["message": "AA==", "reason": "r"]), "sign without sealed"),
    ([argv0, "sign"], req(["sealed": "%%%", "message": "AA==", "reason": "r"]), "sign with bad base64"),
    ([argv0, "sign"], req(["sealed": "AA==", "message": "AA=="]), "sign without reason"),
]
for (args, input, what) in usage {
    let r = run(arguments: args, stdin: input, backend: soft)
    check(r.code == .usage && r.stdout.isEmpty, "usage: \(what)")
}
let bad = run(arguments: [argv0, "sign"], stdin: req(["sealed": "AAAA", "message": "AA==", "reason": "r"]), backend: soft)
check(bad.code == .keyNotUsable, "a sealed key that does not open is exit 4")

// The real enclave backend on this machine.
let enclave = EnclaveBackend()
print("Secure Enclave available here: \(SecureEnclave.isAvailable)")
if !SecureEnclave.isAvailable {
    let e = run(arguments: [argv0, "create"], stdin: req([:]), backend: enclave)
    check(e.code == .noEnclave, "no enclave: create is exit 3")
    let e2 = run(arguments: [argv0, "sign"], stdin: req(["sealed": "AAAA", "message": "AA==", "reason": "r"]), backend: enclave)
    check(e2.code == .noEnclave, "no enclave: sign is exit 3")
}

print(failures == 0 ? "selftest: all passed" : "selftest: \(failures) failed")
exit(failures == 0 ? 0 : 1)
