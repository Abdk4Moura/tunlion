// Entry point of tunlion-touchid; the logic is in core.swift.
import Foundation

let request = FileHandle.standardInput.readDataToEndOfFile()
let result = run(arguments: CommandLine.arguments, stdin: request, backend: EnclaveBackend())
FileHandle.standardOutput.write(result.stdout)
FileHandle.standardError.write(result.stderr)
exit(result.code.rawValue)
