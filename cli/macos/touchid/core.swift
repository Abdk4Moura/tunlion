// tunlion-touchid: the Mac's Touch ID owner key (cli/src/touchid.rs).
//
// A P-256 key in the Secure Enclave with the access control
// [.privateKeyUsage, .userPresence]: each signature needs Touch ID, or the
// login password as its fallback. The sealed key is returned to the caller,
// which keeps it in a file; this program reads and writes no files and keeps
// no state.
//
// Protocol: `tunlion-touchid <op>`, one JSON object on stdin, one on stdout.
// Binary values are standard base64.
//   create      {}                          -> {sealed, public_key}
//   sign        {sealed, message, reason}   -> {signature, public_key}
//   public-key  {sealed}                    -> {public_key}
//   version     {}                          -> {protocol}
// public_key is SEC1 uncompressed (x963, 65 bytes); signature is ASN.1 DER
// ECDSA over SHA-256(message).
// Exit codes: 0 ok, 1 other failure, 2 cancelled, 3 no Secure Enclave,
// 4 the sealed key does not open here, 5 usage. On failure stderr carries
// {"error": <code>, "message": <text>}.

import CryptoKit
import Foundation
import LocalAuthentication

enum ExitCode: Int32 {
    case ok = 0
    case other = 1
    case cancelled = 2
    case noEnclave = 3
    case keyNotUsable = 4
    case usage = 5
}

struct Failure: Error {
    let code: ExitCode
    let message: String
}

protocol Backend {
    func create() throws -> (sealed: Data, publicKey: Data)
    func sign(sealed: Data, message: Data, reason: String) throws -> (signature: Data, publicKey: Data)
    func publicKey(sealed: Data) throws -> Data
}

let protocolVersion = 1

func field(_ input: [String: Any], _ name: String) throws -> Data {
    guard let s = input[name] as? String, let d = Data(base64Encoded: s) else {
        throw Failure(code: .usage, message: "missing or invalid '\(name)'")
    }
    return d
}

/// Run one request; returns the JSON answer.
func handle(op: String, input: Data, backend: Backend) throws -> Data {
    guard let obj = try? JSONSerialization.jsonObject(with: input), let req = obj as? [String: Any] else {
        throw Failure(code: .usage, message: "the request is not a JSON object")
    }
    let answer: [String: Any]
    switch op {
    case "create":
        let k = try backend.create()
        answer = ["sealed": k.sealed.base64EncodedString(), "public_key": k.publicKey.base64EncodedString()]
    case "sign":
        let sealed = try field(req, "sealed")
        let message = try field(req, "message")
        guard let reason = req["reason"] as? String, !reason.isEmpty else {
            throw Failure(code: .usage, message: "missing 'reason'")
        }
        let s = try backend.sign(sealed: sealed, message: message, reason: reason)
        answer = ["signature": s.signature.base64EncodedString(), "public_key": s.publicKey.base64EncodedString()]
    case "public-key":
        let pk = try backend.publicKey(sealed: try field(req, "sealed"))
        answer = ["public_key": pk.base64EncodedString()]
    case "version":
        answer = ["protocol": protocolVersion]
    default:
        throw Failure(code: .usage, message: "unknown operation '\(op)'")
    }
    return try JSONSerialization.data(withJSONObject: answer, options: [.sortedKeys])
}

/// Map an error from LocalAuthentication or CryptoKit, following underlying
/// errors: a cancelled dialog is `cancelled`, anything else `other`.
func classify(_ error: Error, otherwise: ExitCode) -> Failure {
    if let f = error as? Failure { return f }
    var e: NSError? = error as NSError
    while let cur = e {
        if cur.domain == LAErrorDomain {
            switch LAError.Code(rawValue: cur.code) {
            case .userCancel?, .appCancel?, .systemCancel?:
                return Failure(code: .cancelled, message: "cancelled")
            default:
                break
            }
        }
        e = cur.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return Failure(code: otherwise, message: String(describing: error))
}

struct EnclaveBackend: Backend {
    func requireEnclave() throws {
        guard SecureEnclave.isAvailable else {
            throw Failure(code: .noEnclave, message: "this Mac has no Secure Enclave")
        }
    }

    func create() throws -> (sealed: Data, publicKey: Data) {
        try requireEnclave()
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &cfError
        ) else {
            throw Failure(code: .other, message: "access control: \(String(describing: cfError?.takeRetainedValue()))")
        }
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access)
            return (key.dataRepresentation, key.publicKey.x963Representation)
        } catch {
            throw classify(error, otherwise: .other)
        }
    }

    func load(_ sealed: Data, context: LAContext?) throws -> SecureEnclave.P256.Signing.PrivateKey {
        try requireEnclave()
        do {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        } catch {
            throw classify(error, otherwise: .keyNotUsable)
        }
    }

    func sign(sealed: Data, message: Data, reason: String) throws -> (signature: Data, publicKey: Data) {
        let context = LAContext()
        context.localizedReason = reason
        let key = try load(sealed, context: context)
        do {
            let sig = try key.signature(for: message)
            return (sig.derRepresentation, key.publicKey.x963Representation)
        } catch {
            throw classify(error, otherwise: .other)
        }
    }

    func publicKey(sealed: Data) throws -> Data {
        try load(sealed, context: nil).publicKey.x963Representation
    }
}

/// The program: parse argv and stdin, answer on stdout, fail on stderr.
func run(arguments: [String], stdin: Data, backend: Backend) -> (code: ExitCode, stdout: Data, stderr: Data) {
    do {
        guard arguments.count == 2 else {
            throw Failure(code: .usage, message: "usage: tunlion-touchid create|sign|public-key|version < request.json")
        }
        let out = try handle(op: arguments[1], input: stdin, backend: backend)
        return (.ok, out, Data())
    } catch {
        let f = classify(error, otherwise: .other)
        let body = (try? JSONSerialization.data(
            withJSONObject: ["error": Int(f.code.rawValue), "message": f.message], options: [.sortedKeys]
        )) ?? Data()
        return (f.code, Data(), body)
    }
}
