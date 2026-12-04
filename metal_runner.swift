import Foundation
import Metal

enum BenchmarkError: Error {
    case invalidInput, missingDevice, allocation, dispatch(String)
}

struct Workload: Decodable {
    let jobs: [[UInt32]]
    let count: Int
    let batch: Int
}

func run() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 4 else { throw BenchmarkError.invalidInput }
    let input = try Data(contentsOf: URL(fileURLWithPath: arguments[2]))
    let work = try JSONDecoder().decode(Workload.self, from: input)
    guard work.jobs.allSatisfy({ $0.count == 11 }), !work.jobs.isEmpty,
          work.count > 0, work.batch > 0 else { throw BenchmarkError.invalidInput }
    guard let device = MTLCreateSystemDefaultDevice() else { throw BenchmarkError.missingDevice }
    let source = try String(contentsOfFile: arguments[1], encoding: .utf8)
    let library = try device.makeLibrary(source: source, options: nil)
    guard let function = library.makeFunction(name: "hash_nonces"),
          let queue = device.makeCommandQueue() else { throw BenchmarkError.allocation }
    let pipeline = try device.makeComputePipelineState(function: function)
    let byteCount = work.count * work.jobs.count * 32
    guard byteCount <= device.maxBufferLength,
          let output = device.makeBuffer(length: byteCount, options: .storageModeShared)
    else { throw BenchmarkError.allocation }
    let width = min(pipeline.maxTotalThreadsPerThreadgroup, pipeline.threadExecutionWidth * 4)
    var durations: [Double] = []
    for _ in 0..<3 {
        let begin = ProcessInfo.processInfo.systemUptime
        for (jobIndex, job) in work.jobs.enumerated() {
            for offset in stride(from: 0, to: work.count, by: work.batch) {
                let count = min(work.batch, work.count - offset)
                let parameters = job + [UInt32(offset), UInt32(count)]
                guard let command = queue.makeCommandBuffer(),
                      let encoder = command.makeComputeCommandEncoder()
                else { throw BenchmarkError.allocation }
                encoder.setComputePipelineState(pipeline)
                encoder.setBuffer(output, offset: (jobIndex * work.count + offset) * 32, index: 0)
                parameters.withUnsafeBufferPointer { buffer in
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
                    throw BenchmarkError.dispatch(command.error?.localizedDescription ?? "GPU command failed")
                }
            }
        }
        durations.append(ProcessInfo.processInfo.systemUptime - begin)
    }
    try Data(bytes: output.contents(), count: byteCount).write(to: URL(fileURLWithPath: arguments[3]))
    let stats: [String: Any] = ["device": device.name, "seconds": durations]
    let data = try JSONSerialization.data(withJSONObject: stats)
    print(String(decoding: data, as: UTF8.self))
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("Metal benchmark failed: \(error)\n".utf8))
    exit(1)
}
