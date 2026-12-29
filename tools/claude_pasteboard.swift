import AppKit
import Darwin

// Handle only image reads. Never evaluate AppleScript in this process.
enum Request {
    case info, hex, png, file(String)
}

func request(_ args: [String]) -> Request? {
    if args == ["--png"] { return .png }
    if args == ["--info"] { return .info }
    guard !args.isEmpty, args.count.isMultiple(of: 2) else { return nil }
    var lines = [String]()
    for index in stride(from: 0, to: args.count, by: 2) {
        guard args[index] == "-e" else { return nil }
        lines.append(args[index + 1])
    }
    let script = lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    switch script {
    case "clipboard info", "return clipboard info": return .info
    case "the clipboard as «class PNGf»", "return the clipboard as «class PNGf»": return .hex
    default: break
    }

    // A complete, single-purpose script with a literal temporary file destination.
    let pattern = #"(?i)\Aset (\w+) to (?:\()?the clipboard as «class PNGf»\)?\s+set (\w+) to open for access \(?POSIX file "([^"\r\n]+[.]png)"\)? with write permission\s+(?:set eof (?:of )?\2 to 0\s+)?write \1 to \2\s+close access \2\z"#
    guard let regex = try? NSRegularExpression(pattern: pattern),
          let match = regex.firstMatch(in: script, range: NSRange(script.startIndex..., in: script)),
          let range = Range(match.range(at: 3), in: script) else { return nil }
    return .file(String(script[range]))
}

func png(_ board: NSPasteboard) -> Data? {
    if let data = board.data(forType: .png) { return data }
    guard let data = board.data(forType: .tiff),
          let bitmap = NSBitmapImageRep(data: data) else { return nil }
    return bitmap.representation(using: .png, properties: [:])
}

func writeTemporary(_ data: Data, path: String) throws {
    let destination = URL(fileURLWithPath: path)
    let directory = destination.deletingLastPathComponent().resolvingSymlinksInPath()
    let allowed = [FileManager.default.temporaryDirectory, URL(fileURLWithPath: "/tmp")]
    guard path.hasPrefix("/"), allowed.contains(where: { $0.resolvingSymlinksInPath().path == directory.path })
    else { throw CocoaError(.fileWriteNoPermission) }
    let file = directory.appendingPathComponent(destination.lastPathComponent)
    let fd = open(file.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw CocoaError(.fileWriteFileExists) }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
        try handle.write(contentsOf: data)
        try handle.close()
    } catch {
        try? FileManager.default.removeItem(at: file)
        throw error
    }
}

let args = Array(CommandLine.arguments.dropFirst())
if args == ["--selftest"] {
    let board = NSPasteboard.withUniqueName()
    defer { board.releaseGlobally() }
    guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 1, pixelsHigh: 1,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
        let fixture = bitmap.representation(using: .png, properties: [:]),
        board.setData(fixture, forType: .png), png(board) == fixture else { exit(1) }
    let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
    let script = "set img to the clipboard as «class PNGf»\nset f to open for access POSIX file \"\(path.path)\" with write permission\nwrite img to f\nclose access f"
    guard case let .file(output) = request(["-e", script]) else { exit(1) }
    try writeTemporary(fixture, path: output)
    defer { try? FileManager.default.removeItem(at: path) }
    guard try Data(contentsOf: path) == fixture else { exit(1) }
    print("PNG OK")
} else if let operation = request(args) {
    let image = png(.general)
    switch operation {
    case .info:
        print(image.map { "«class PNGf», \($0.count)" } ?? "")
    case .hex:
        guard let data = image else { exit(1) }
        print("«data PNGf" + data.map { String(format: "%02X", $0) }.joined() + "»")
    case .png:
        guard let data = image else { exit(1) }
        FileHandle.standardOutput.write(data)
    case let .file(path):
        guard let data = image else { exit(1) }
        do { try writeTemporary(data, path: path) } catch { exit(1) }
    }
} else {
    exit(64)
}
