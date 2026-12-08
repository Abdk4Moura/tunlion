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

import Foundation

let result = run(arguments: CommandLine.arguments, backend: EnclaveBackend())
FileHandle.standardOutput.write(result.stdout)
exit(result.code)
