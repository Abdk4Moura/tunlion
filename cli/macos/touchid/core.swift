// tunlion-touchid: the macOS Touch ID owner key.
//
// A Secure Enclave P-256 key, unlocked by Touch ID (or the login password),
// created and used only here. tunlion builds the WebAuthn-shaped assertion
// around the signature; this helper creates the key, reports its public key
// and signs the bytes it is handed.
//
//   tunlion-touchid create <file>
//   tunlion-touchid sign <file> <message-hex>
//   tunlion-touchid pubkey <file>
//
// One JSON object per run. The sealed key is written to <file> with mode 0600;
// the private key never leaves that file and is never printed. A cancel at the
// system prompt exits 2 and prints that nothing was signed.
//
// The Secure Enclave sits behind KeyBackend. This file is built twice: with
// main.swift (the helper) and with selftest/main.swift, where a software key
// stands in for the enclave so the protocol is exercised on a CI runner.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

let usageText = "usage: tunlion-touchid create <file> | sign <file> <message-hex> [<reason>] | pubkey <file>"

/// What the system prompt says it is approving.
let touchIDReason = "confirm this owner action with Touch ID"

enum HelperError: Error {
    case message(String)
}

/// The key operations the helper needs. `EnclaveBackend` is the real one; the
/// self-test substitutes a software P-256 key.
protocol KeyBackend {
    /// Create a key: its sealed bytes, and its SEC1 x963 public key.
    func create() throws -> (sealed: Data, publicKey: Data)
    /// Sign `message` with the sealed key, behind the system's presence check.
    func sign(sealed: Data, message: Data, reason: String) throws -> Data
    /// The sealed key's SEC1 x963 public key.
    func publicKey(sealed: Data) throws -> Data
}

/// What one run produced: the exit code and the one JSON line on stdout.
struct RunResult {
    let code: Int32
    let stdout: Data
}

func jsonLine(_ fields: [String: Any]) -> Data {
    let data = (try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])) ?? Data()
    return data + Data([0x0a])
}

func failure(_ code: String, _ message: String, status: Int32 = 1) -> RunResult {
    RunResult(code: status, stdout: jsonLine(["ok": false, "error": code, "message": message]))
}

/// Whether an error, or any error it wraps, is the person cancelling the
/// system prompt. The UI frameworks nest the LAError inside another error.
func cancelled(_ error: Error) -> Bool {
    var current: NSError? = error as NSError
    while let e = current {
        if e.domain == LAErrorDomain {
            switch LAError.Code(rawValue: e.code) {
            case .userCancel?, .appCancel?, .systemCancel?:
                return true
            default:
                break
            }
        }
        current = e.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return false
}

func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func bytes(hex string: String) throws -> Data {
    let s = string.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !s.isEmpty, s.count % 2 == 0 else {
        throw HelperError.message("the message must be a non-empty, even number of hex characters")
    }
    var out = Data(capacity: s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        guard let byte = UInt8(String(s[i..<j]), radix: 16) else {
            throw HelperError.message("the message is not hex")
        }
        out.append(byte)
        i = j
    }
    return out
}

/// SEC1 compressed form: 0x02 or 0x03 for the parity of Y, then X.
func compressed(x963 raw: Data) throws -> Data {
    guard raw.count == 65, raw.first == 0x04 else {
        throw HelperError.message("the key is not an uncompressed P-256 public key")
    }
    var out = Data([(raw[raw.count - 1] & 1) == 1 ? 0x03 : 0x02])
    out.append(contentsOf: raw[1..<33])
    return out
}

/// Create the key, sealed under the Secure Enclave, gated by user presence
/// (Touch ID, with the login password as the system's fallback), then write
/// the sealed bytes owner-only.
func create(file path: String, backend: KeyBackend) throws -> [String: Any] {
    let key = try backend.create()
    let url = URL(fileURLWithPath: path)
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
    )
    // The caller has already refused to replace a live key; anything here is
    // an orphan from an unfinished enrolment.
    try? FileManager.default.removeItem(at: url)
    guard FileManager.default.createFile(
        atPath: path,
        contents: key.sealed,
        attributes: [.posixPermissions: 0o600]
    ) else {
        throw HelperError.message("could not write \(path)")
    }
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    return ["ok": true, "public_key": hex(try compressed(x963: key.publicKey)), "file": path]
}

func sealedBytes(_ path: String) throws -> Data {
    guard FileManager.default.fileExists(atPath: path) else {
        throw HelperError.message("no Touch ID key at \(path)")
    }
    return try Data(contentsOf: URL(fileURLWithPath: path))
}

/// The prompt's reason: the caller names what the touch approves (for example
/// "turn lockdown off on desk"), bounded and printable; otherwise the generic
/// owner action.
func signReason(_ given: String?) -> String {
    guard let given = given, !given.isEmpty, given.count <= 120,
          given.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
        return touchIDReason
    }
    return given
}

func sign(file path: String, messageHex: String, reason: String? = nil, backend: KeyBackend) throws -> [String: Any] {
    let sealed = try sealedBytes(path)
    let message = try bytes(hex: messageHex)
    let signature = try backend.sign(sealed: sealed, message: message, reason: signReason(reason))
    return ["ok": true, "signature": hex(signature)]
}

func publicKey(file path: String, backend: KeyBackend) throws -> [String: Any] {
    let sealed = try sealedBytes(path)
    return ["ok": true, "public_key": hex(try compressed(x963: try backend.publicKey(sealed: sealed)))]
}

/// Run one command and return what the helper prints and its exit code.
func run(arguments: [String], backend: KeyBackend) -> RunResult {
    let args = Array(arguments.dropFirst())
    do {
        switch args.count {
        case 2 where args[0] == "create":
            return RunResult(code: 0, stdout: jsonLine(try create(file: args[1], backend: backend)))
        case 3 where args[0] == "sign":
            return RunResult(code: 0, stdout: jsonLine(try sign(file: args[1], messageHex: args[2], backend: backend)))
        case 4 where args[0] == "sign":
            return RunResult(code: 0, stdout: jsonLine(try sign(file: args[1], messageHex: args[2], reason: args[3], backend: backend)))
        case 2 where args[0] == "pubkey":
            return RunResult(code: 0, stdout: jsonLine(try publicKey(file: args[1], backend: backend)))
        default:
            return failure("usage", usageText)
        }
    } catch HelperError.message(let text) {
        return failure("failed", text)
    } catch {
        if cancelled(error) {
            return failure("cancelled", "cancelled, nothing signed", status: 2)
        }
        return failure("failed", error.localizedDescription)
    }
}

/// The Secure Enclave: a P-256 key with [.privateKeyUsage, .userPresence].
struct EnclaveBackend: KeyBackend {
    func requireEnclave() throws {
        guard SecureEnclave.isAvailable else {
            throw HelperError.message("this Mac has no Secure Enclave")
        }
    }

    func create() throws -> (sealed: Data, publicKey: Data) {
        try requireEnclave()
        var failure: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &failure
        ) else {
            throw HelperError.message("could not build the key's access control")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return (key.dataRepresentation, key.publicKey.x963Representation)
    }

    private func load(_ sealed: Data, context: LAContext?) throws -> SecureEnclave.P256.Signing.PrivateKey {
        try requireEnclave()
        return try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: sealed,
            authenticationContext: context
        )
    }

    func sign(sealed: Data, message: Data, reason: String) throws -> Data {
        let context = LAContext()
        context.localizedReason = reason
        context.localizedFallbackTitle = "Use login password"
        let key = try load(sealed, context: context)
        return try key.signature(for: message).derRepresentation
    }

    func publicKey(sealed: Data) throws -> Data {
        let context = LAContext()
        context.localizedReason = touchIDReason
        context.localizedFallbackTitle = "Use login password"
        return try load(sealed, context: context).publicKey.x963Representation
    }
}
