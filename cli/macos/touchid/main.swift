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
// Compiled by the release workflows with swiftc; it is not a script.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

let usage = "usage: tunlion-touchid create <file> | sign <file> <message-hex> | pubkey <file>"

enum HelperError: Error {
    case message(String)
}

func emit(_ fields: [String: Any]) {
    let data = (try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])) ?? Data()
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0a]))
}

func fail(_ code: String, _ message: String, status: Int32 = 1) -> Never {
    emit(["ok": false, "error": code, "message": message])
    exit(status)
}

func cancelled(_ error: Error) -> Bool {
    let ns = error as NSError
    // LAError.userCancel (-2): the person pressed Cancel, nothing was signed.
    return ns.code == -2 && ns.domain.contains("LocalAuthentication")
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
func compressed(_ key: P256.Signing.PublicKey) -> Data {
    let raw = key.x963Representation
    var out = Data([(raw[raw.count - 1] & 1) == 1 ? 0x03 : 0x02])
    out.append(contentsOf: raw[1..<33])
    return out
}

/// Create the key, sealed under the Secure Enclave, gated by user presence
/// (Touch ID, with the login password as the system's fallback).
func create(file path: String) throws -> [String: Any] {
    guard SecureEnclave.isAvailable else {
        throw HelperError.message("this Mac has no Secure Enclave")
    }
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
        contents: key.dataRepresentation,
        attributes: [.posixPermissions: 0o600]
    ) else {
        throw HelperError.message("could not write \(path)")
    }
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    return ["ok": true, "public_key": hex(compressed(key.publicKey)), "file": path]
}

/// Reload the sealed key. Every use goes through the system prompt.
func load(_ path: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
    guard FileManager.default.fileExists(atPath: path) else {
        throw HelperError.message("no Touch ID key at \(path)")
    }
    let sealed = try Data(contentsOf: URL(fileURLWithPath: path))
    let context = LAContext()
    context.localizedReason = "confirm this owner action with Touch ID"
    context.localizedFallbackTitle = "Use login password"
    return try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: sealed,
        authenticationContext: context
    )
}

let arguments = Array(CommandLine.arguments.dropFirst())

do {
    switch arguments.count {
    case 2 where arguments[0] == "create":
        emit(try create(file: arguments[1]))
    case 3 where arguments[0] == "sign":
        let key = try load(arguments[1])
        let message = try bytes(hex: arguments[2])
        let signature = try key.signature(for: message)
        emit(["ok": true, "signature": hex(signature.derRepresentation)])
    case 2 where arguments[0] == "pubkey":
        let key = try load(arguments[1])
        emit(["ok": true, "public_key": hex(compressed(key.publicKey))])
    default:
        fail("usage", usage)
    }
} catch HelperError.message(let text) {
    fail("failed", text)
} catch {
    if cancelled(error) {
        fail("cancelled", "cancelled, nothing signed", status: 2)
    }
    fail("failed", error.localizedDescription)
}
