import Darwin
import Foundation
import Metal

enum ScanError: Error {
    case invalidInput, missingDevice, allocation, dispatch(String)
}

struct Request: Decodable {
    let params: [UInt32]
    let batches: Int?
}

func respond(_ message: [String: Any]) throws {
    let data = try JSONSerialization.data(withJSONObject: message)
    print(String(decoding: data, as: UTF8.self))
    fflush(stdout)
}

func serve() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 2 || (arguments.count == 3 && ["--stitched", "--round61", "--reuse"].contains(arguments[2]))
    else { throw ScanError.invalidInput }
    let stitched = arguments.last == "--stitched"
    let reuse = arguments.last == "--reuse"
    guard let device = MTLCreateSystemDefaultDevice() else { throw ScanError.missingDevice }
    let source = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    let library = try device.makeLibrary(source: source, options: nil)
    let scanKernel: String
    switch arguments.last {
    case "--stitched": scanKernel = "scan_stitched_headers"
    case "--round61": scanKernel = "scan_nonces_round61"
    case "--reuse": scanKernel = "scan_nonces_reuse"
    default: scanKernel = "scan_nonces"
    }
    let scanWords = stitched ? 40 : (reuse ? 29 : 21)
    guard let function = library.makeFunction(name: scanKernel),
          let queue = device.makeCommandQueue(),
          let result = device.makeBuffer(length: MemoryLayout<UInt32>.stride, options: .storageModeShared)
    else { throw ScanError.allocation }
    let pipeline = try device.makeComputePipelineState(function: function)
    let width = min(pipeline.maxTotalThreadsPerThreadgroup, pipeline.threadExecutionWidth * 4)
    let resultValue = result.contents().bindMemory(to: UInt32.self, capacity: 1)
    try respond(["device": device.name])
    var headers: MTLBuffer?
    var measurement: (MTLComputePipelineState, MTLComputePipelineState)?
    var groupBuffer: MTLBuffer?
    var batchBuffer: MTLBuffer?
    while let line = readLine() {
        let request = try JSONDecoder().decode(Request.self, from: Data(line.utf8))
        guard request.params.count == (request.batches == nil ? scanWords : (stitched ? 40 : 21)), request.params[12] > 0 else { throw ScanError.invalidInput }
        let count = Int(request.params[12])
        if let batches = request.batches {
            guard !stitched, (1...5).contains(batches), count <= 1_000_000,
                  UInt64(request.params[11]) + UInt64(count * batches) <= 1 << 32
            else { throw ScanError.invalidInput }
            if measurement == nil {
                guard let groupFunction = library.makeFunction(name: "measure_nonce_groups"),
                      let batchFunction = library.makeFunction(name: "measure_nonce_batches")
                else { throw ScanError.allocation }
                measurement = (try device.makeComputePipelineState(function: groupFunction),
                               try device.makeComputePipelineState(function: batchFunction))
            }
            guard let (groupPipeline, batchPipeline) = measurement,
                  groupPipeline.maxTotalThreadsPerThreadgroup >= 128,
                  batchPipeline.maxTotalThreadsPerThreadgroup >= 128
            else { throw ScanError.allocation }
            var groupsPerBatch = UInt32((count + 127) / 128)
            let wordsPerRecord = 10
            let stride = wordsPerRecord * MemoryLayout<UInt32>.stride
            let groupCount = Int(groupsPerBatch) * batches
            if (groupBuffer?.length ?? 0) < groupCount * stride {
                groupBuffer = device.makeBuffer(length: groupCount * stride, options: .storageModePrivate)
            }
            if (batchBuffer?.length ?? 0) < batches * stride {
                batchBuffer = device.makeBuffer(length: batches * stride, options: .storageModeShared)
            }
            guard let groupBuffer, let batchBuffer, let command = queue.makeCommandBuffer(),
                  let groupEncoder = command.makeComputeCommandEncoder()
            else { throw ScanError.allocation }
            let lanes = MTLSize(width: 128, height: 1, depth: 1)
            groupEncoder.setComputePipelineState(groupPipeline)
            groupEncoder.setBuffer(groupBuffer, offset: 0, index: 0)
            request.params.withUnsafeBufferPointer { buffer in
                groupEncoder.setBytes(buffer.baseAddress!, length: buffer.count * MemoryLayout<UInt32>.stride,
                                      index: 1)
            }
            groupEncoder.dispatchThreadgroups(MTLSize(width: groupCount, height: 1, depth: 1),
                                              threadsPerThreadgroup: lanes)
            groupEncoder.endEncoding()
            guard let batchEncoder = command.makeComputeCommandEncoder() else { throw ScanError.allocation }
            batchEncoder.setComputePipelineState(batchPipeline)
            batchEncoder.setBuffer(batchBuffer, offset: 0, index: 0)
            batchEncoder.setBuffer(groupBuffer, offset: 0, index: 1)
            batchEncoder.setBytes(&groupsPerBatch, length: MemoryLayout<UInt32>.stride, index: 2)
            batchEncoder.dispatchThreadgroups(MTLSize(width: batches, height: 1, depth: 1),
                                              threadsPerThreadgroup: lanes)
            batchEncoder.endEncoding()
            command.commit()
            command.waitUntilCompleted()
            if command.status != .completed {
                throw ScanError.dispatch(command.error?.localizedDescription ?? "GPU measurement failed")
            }
            let words = batchBuffer.contents().bindMemory(to: UInt32.self, capacity: batches * wordsPerRecord)
            let results = (0..<batches).map { index in
                Array(UnsafeBufferPointer(start: words.advanced(by: index * wordsPerRecord),
                                          count: wordsPerRecord))
            }
            try respond(["stats": results])
            continue
        }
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
