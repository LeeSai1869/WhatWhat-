import Darwin
import Foundation
import Metal

enum ScanError: Error {
    case invalidInput, missingDevice, allocation, dispatch(String)
}

struct Request: Decodable {
    let params: [UInt32]
}

func respond(_ message: [String: Any]) throws {
    let data = try JSONSerialization.data(withJSONObject: message)
    print(String(decoding: data, as: UTF8.self))
    fflush(stdout)
}

func serve() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 2 || (arguments.count == 3 && arguments[2] == "--stitched")
    else { throw ScanError.invalidInput }
    let stitched = arguments.count == 3
    guard let device = MTLCreateSystemDefaultDevice() else { throw ScanError.missingDevice }
    let source = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    let library = try device.makeLibrary(source: source, options: nil)
    guard let function = library.makeFunction(name: stitched ? "scan_stitched_headers" : "scan_nonces"),
          let queue = device.makeCommandQueue(),
          let result = device.makeBuffer(length: MemoryLayout<UInt32>.stride, options: .storageModeShared)
    else { throw ScanError.allocation }
    let pipeline = try device.makeComputePipelineState(function: function)
    let width = min(pipeline.maxTotalThreadsPerThreadgroup, pipeline.threadExecutionWidth * 4)
    let resultValue = result.contents().bindMemory(to: UInt32.self, capacity: 1)
    try respond(["device": device.name])
    var headers: MTLBuffer?
    while let line = readLine() {
        let request = try JSONDecoder().decode(Request.self, from: Data(line.utf8))
        guard request.params.count == (stitched ? 40 : 21), request.params[12] > 0 else { throw ScanError.invalidInput }
        let count = Int(request.params[12])
        if stitched {
            // The complete prefix accompanies the scan parameters in this mode.
            let prefix = Array(request.params.suffix(19))
            let length = count * 80
            guard length <= device.maxBufferLength else { throw ScanError.allocation }
            if (headers?.length ?? 0) < length {
                headers = device.makeBuffer(length: length, options: .storageModeShared)
            }
            guard let buffer = headers else { throw ScanError.allocation }
            let words = buffer.contents().bindMemory(to: UInt32.self, capacity: length / 4)
            prefix.withUnsafeBufferPointer { source in
                for index in 0..<count {
                    let header = words.advanced(by: index * 20)
                    memcpy(header, source.baseAddress!, 76)
                    header[19] = request.params[11] &+ UInt32(index)
                }
            }
        }
        resultValue.pointee = UInt32.max
        guard let command = queue.makeCommandBuffer(),
              let encoder = command.makeComputeCommandEncoder()
        else { throw ScanError.allocation }
        encoder.setComputePipelineState(pipeline)
        encoder.setBuffer(result, offset: 0, index: 0)
        if stitched { encoder.setBuffer(headers, offset: 0, index: 2) }
        request.params.withUnsafeBufferPointer { buffer in
            encoder.setBytes(buffer.baseAddress!, length: buffer.count * MemoryLayout<UInt32>.stride,
                             index: 1)
        }
        encoder.dispatchThreadgroups(
            MTLSize(width: (count + width - 1) / width, height: 1, depth: 1),
            threadsPerThreadgroup: MTLSize(width: width, height: 1, depth: 1))
        encoder.endEncoding()
        command.commit()
        command.waitUntilCompleted()
        if command.status != .completed {
            throw ScanError.dispatch(command.error?.localizedDescription ?? "GPU command failed")
        }
        let hit = resultValue.pointee
        try respond(["hit": hit == UInt32.max ? 0 : Int(hit) + 1])
    }
}

do {
    try serve()
} catch {
    FileHandle.standardError.write(Data("Metal miner failed: \(error)\n".utf8))
    exit(1)
}
