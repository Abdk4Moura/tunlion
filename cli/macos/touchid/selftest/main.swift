// Self-test of tunlion-touchid's command protocol, run on a macOS CI runner
// (no Touch ID, nobody to answer a prompt): a software P-256 key stands in for
// the Secure Enclave. Built from ../core.swift and this file by
// ../build.sh selftest.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

var failures = 0
func check(_ ok: Bool, _ what: String) {
    print("\(ok ? "ok  " : "FAIL") \(what)")
    if !ok { failures += 1 }
}

final class SoftwareBackend: KeyBackend {
    var lastPublicKey: Data?
    var lastReason: String?
    var nextError: Error?
    private var keys: [Data: P256.Signing.PrivateKey] = [:]

    func create() throws -> (sealed: Data, publicKey: Data) {
        let key = P256.Signing.PrivateKey()
        let sealed = key.rawRepresentation
        keys[sealed] = key
        lastPublicKey = key.publicKey.x963Representation
        return (sealed, key.publicKey.x963Representation)
    }

    func sign(sealed: Data, message: Data, reason: String) throws -> Data {
        lastReason = reason
        if let error = nextError {
            nextError = nil
            throw error
        }
        guard let key = keys[sealed] else {
            throw HelperError.message("not a key sealed here")
        }
        return try key.signature(for: message).derRepresentation
    }

    func publicKey(sealed: Data) throws -> Data {
        guard let key = keys[sealed] else {
            throw HelperError.message("not a key sealed here")
        }
        return key.publicKey.x963Representation
    }
}

func json(_ data: Data) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
}

func hexBytes(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

let soft = SoftwareBackend()
let argv0 = "tunlion-touchid"
let temp = URL(fileURLWithPath: NSTemporaryDirectory())
    .appendingPathComponent("tunlion-touchid-selftest-\(UUID().uuidString)")
try! FileManager.default.createDirectory(at: temp, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: temp) }
let keyPath = temp.appendingPathComponent("key.bin").path

// create: one JSON answer, a 0600 file, a compressed key.
let c = run(arguments: [argv0, "create", keyPath], backend: soft)
check(c.code == 0, "create answers")
let created = json(c.stdout)
check((created["ok"] as? Bool) == true, "create says ok")
let publicHex = created["public_key"] as? String ?? ""
check(publicHex.count == 66, "public key is 66 hex characters")
check(publicHex.hasPrefix("02") || publicHex.hasPrefix("03"), "public key is SEC1 compressed")
check((created["file"] as? String) == keyPath, "create names the file")
check(FileManager.default.fileExists(atPath: keyPath), "create wrote the sealed key")
let attrs = try? FileManager.default.attributesOfItem(atPath: keyPath)
let mode = (attrs?[.posixPermissions] as? NSNumber)?.intValue ?? 0
check(mode & 0o777 == 0o600, "the sealed key is mode 0600")
if let x963 = soft.lastPublicKey, let emitted = try? bytes(hex: publicHex) {
    check((try? compressed(x963: x963)) == emitted, "the emitted key is the created key, compressed")
} else {
    check(false, "the backend and the answer both name a key")
}

// sign: the DER signature verifies over SHA-256(message), and over nothing else.
let message = Data((0..<69).map { UInt8($0) })
let s = run(arguments: [argv0, "sign", keyPath, hexBytes(message)], backend: soft)
check(s.code == 0, "sign answers")
let signed = json(s.stdout)
check((signed["ok"] as? Bool) == true, "sign says ok")
check(soft.lastReason == "confirm this owner action with Touch ID", "the prompt names the owner action")
// sign with a reason: the prompt names what the touch approves.
let named = run(arguments: [argv0, "sign", keyPath, hexBytes(message), "turn lockdown off on desk"], backend: soft)
check(named.code == 0, "sign with a reason answers")
check(soft.lastReason == "turn lockdown off on desk", "the prompt names what the touch approves")
if let x963 = soft.lastPublicKey,
   let pk = try? P256.Signing.PublicKey(x963Representation: x963),
   let der = try? bytes(hex: signed["signature"] as? String ?? ""),
   let sig = try? P256.Signing.ECDSASignature(derRepresentation: der) {
    check(pk.isValidSignature(sig, for: message), "the signature verifies over SHA-256(message)")
    var other = message
    other[0] ^= 1
    check(!pk.isValidSignature(sig, for: other), "the signature does not verify over other bytes")
} else {
    check(false, "the signature and the key parse")
}

// pubkey: the same key, without signing.
let p = run(arguments: [argv0, "pubkey", keyPath], backend: soft)
check(p.code == 0, "pubkey answers")
check((json(p.stdout)["public_key"] as? String) == publicHex, "pubkey returns the same key")

// create replaces an unfinished file and leaves a usable key.
try? "orphan".write(toFile: keyPath, atomically: true, encoding: .utf8)
let again = run(arguments: [argv0, "create", keyPath], backend: soft)
check(again.code == 0, "create replaces an orphan")
check((json(again.stdout)["public_key"] as? String) != publicHex, "a new key was made")

// A cancel, nested under another error, is exit 2 with no signature.
soft.nextError = NSError(domain: "CryptoTokenKit", code: -3, userInfo: [
    NSUnderlyingErrorKey: NSError(domain: LAErrorDomain, code: LAError.Code.userCancel.rawValue),
])
let cancel = run(arguments: [argv0, "sign", keyPath, hexBytes(message)], backend: soft)
check(cancel.code == 2, "cancel is exit 2")
let cancelledAnswer = json(cancel.stdout)
check((cancelledAnswer["ok"] as? Bool) == false, "cancel says it did not sign")
check((cancelledAnswer["error"] as? String) == "cancelled", "cancel reports the cancelled error")
check((cancelledAnswer["message"] as? String) == "cancelled, nothing signed", "cancel says nothing was signed")
check(cancelledAnswer["signature"] == nil, "cancel prints no signature")

// Usage and input errors.
let usageCases: [([String], String)] = [
    ([argv0], "no operation"),
    ([argv0, "frobnicate"], "unknown operation"),
    ([argv0, "create"], "create without a file"),
    ([argv0, "sign", keyPath], "sign without a message"),
    ([argv0, "sign", keyPath, "abc"], "odd hex"),
    ([argv0, "sign", keyPath, "zz"], "not hex"),
]
for (args, what) in usageCases {
    let r = run(arguments: args, backend: soft)
    let answer = json(r.stdout)
    check(r.code == 1 && (answer["ok"] as? Bool) == false, "refused: \(what)")
    check(answer["signature"] == nil, "refused with no signature: \(what)")
}
let usageAnswer = json(run(arguments: [argv0, "frobnicate"], backend: soft).stdout)
check((usageAnswer["error"] as? String) == "usage", "a bad command is a usage error")

let missing = run(arguments: [argv0, "sign", temp.appendingPathComponent("absent.bin").path, "00"], backend: soft)
let missingAnswer = json(missing.stdout)
check(missing.code == 1 && (missingAnswer["message"] as? String ?? "").contains("no Touch ID key at"), "a missing key is refused")

let junk = temp.appendingPathComponent("junk.bin").path
try! Data([0, 1, 2, 3]).write(to: URL(fileURLWithPath: junk))
let junkRun = run(arguments: [argv0, "sign", junk, "00"], backend: soft)
check(junkRun.code == 1 && json(junkRun.stdout)["signature"] == nil, "a file that is not a sealed key signs nothing")

// The real enclave backend on this machine.
let enclave = EnclaveBackend()
print("Secure Enclave available here: \(SecureEnclave.isAvailable)")
if !SecureEnclave.isAvailable {
    let e = run(arguments: [argv0, "create", temp.appendingPathComponent("enclave.bin").path], backend: enclave)
    let answer = json(e.stdout)
    check(e.code == 1 && (answer["message"] as? String ?? "").contains("no Secure Enclave"), "no enclave: create is refused")
}

print(failures == 0 ? "selftest: all passed" : "selftest: \(failures) failed")
exit(failures == 0 ? 0 : 1)
