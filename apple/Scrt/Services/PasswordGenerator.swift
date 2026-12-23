import Foundation
import Security

struct PasswordGeneratorOptions: Sendable, Equatable {
    enum Mode: String, CaseIterable, Identifiable, Sendable {
        case random = "Random"
        case passphrase = "Passphrase"
        var id: String { rawValue }
    }

    var mode: Mode = .random
    var length: Int = 24
    var includeUppercase: Bool = true
    var includeLowercase: Bool = true
    var includeDigits: Bool = true
    var includeSymbols: Bool = true
    var avoidAmbiguous: Bool = true

    var wordCount: Int = 4
    var separator: String = "-"
    var includeNumberInPassphrase: Bool = true
}

enum PasswordGenerator {
    private static let uppercase = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let lowercase = Array("abcdefghijklmnopqrstuvwxyz")
    private static let digits = Array("0123456789")
    private static let symbols = Array("!@#$%^&*-_=+?~")
    private static let ambiguous: Set<Character> = ["0", "O", "o", "1", "l", "I", "|"]

    private static let wordlist: [String] = [
        "amber", "anchor", "apricot", "arctic", "aspen", "atlas", "aurora", "autumn",
        "badger", "bamboo", "beacon", "berry", "birch", "bison", "blaze", "blossom",
        "boulder", "breeze", "bridge", "brook", "canyon", "cedar", "cipher", "citrus",
        "cliff", "cloud", "clover", "cobalt", "comet", "compass", "copper", "coral",
        "cosmos", "creek", "crimson", "crystal", "cypress", "dawn", "delta", "desert",
        "dolphin", "dragon", "drift", "dune", "eagle", "echo", "ember", "emerald",
        "falcon", "fern", "fjord", "flame", "flint", "forest", "fossil", "frost",
        "galaxy", "garden", "garnet", "geyser", "glacier", "granite", "grove", "harbor",
        "harvest", "hawk", "hazel", "horizon", "indigo", "island", "ivory", "jade",
        "jasper", "juniper", "kayak", "kestrel", "lagoon", "lantern", "larch", "laurel",
        "linen", "lotus", "lunar", "magnet", "maple", "marble", "meadow", "mercury",
        "meteor", "mineral", "mirror", "mist", "monarch", "moss", "nebula", "nectar",
        "north", "nutmeg", "oasis", "obsidian", "ocean", "olive", "onyx", "opal",
        "orbit", "orchid", "osprey", "otter", "palm", "panther", "pebble", "pelican",
        "pepper", "phoenix", "pine", "planet", "plume", "polar", "prairie", "prism",
        "pulse", "quartz", "quiver", "radish", "rain", "raven", "reef", "ridge",
        "ripple", "river", "robin", "rocket", "saffron", "sage", "salmon", "sand",
        "sapphire", "saturn", "scarlet", "sequoia", "shadow", "shell", "sierra", "silver",
        "skyline", "slate", "solstice", "spark", "sparrow", "spruce", "star", "stone",
        "storm", "summit", "sunbeam", "swift", "sycamore", "tangerine", "tempest", "thistle",
        "thunder", "tidal", "tiger", "timber", "topaz", "torrent", "trail", "trident",
        "tundra", "turtle", "twilight", "umber", "valley", "velvet", "venture", "verbena",
        "vertex", "violet", "voyage", "walnut", "wave", "whisper", "willow", "winter",
        "wren", "yarrow", "zenith", "zephyr", "zinc", "zircon"
    ]

    static func generate(options: PasswordGeneratorOptions = PasswordGeneratorOptions()) -> String {
        switch options.mode {
        case .random:
            return generateRandom(options: options)
        case .passphrase:
            return generatePassphrase(options: options)
        }
    }

    static func estimatedEntropyBits(options: PasswordGeneratorOptions) -> Int {
        switch options.mode {
        case .random:
            let poolSize = characterPools(for: options).reduce(0) { $0 + $1.count }
            guard poolSize > 1 else { return 0 }
            return Int((Double(options.length) * log2(Double(poolSize))).rounded())
        case .passphrase:
            let wordBits = Double(options.wordCount) * log2(Double(wordlist.count))
            let numBits = options.includeNumberInPassphrase ? log2(900.0) : 0
            return Int((wordBits + numBits).rounded())
        }
    }

    private static func characterPools(for options: PasswordGeneratorOptions) -> [[Character]] {
        var pools: [[Character]] = []
        let filter: ([Character]) -> [Character] = { chars in
            options.avoidAmbiguous ? chars.filter { !ambiguous.contains($0) } : chars
        }
        if options.includeUppercase { pools.append(filter(uppercase)) }
        if options.includeLowercase { pools.append(filter(lowercase)) }
        if options.includeDigits { pools.append(filter(digits)) }
        if options.includeSymbols { pools.append(filter(symbols)) }
        if pools.isEmpty {
            pools.append(filter(lowercase))
            pools.append(filter(digits))
        }
        return pools
    }

    private static func generateRandom(options: PasswordGeneratorOptions) -> String {
        let pools = characterPools(for: options)
        let combined = pools.flatMap { $0 }
        let targetLength = max(8, min(128, options.length))

        var chars: [Character] = []
        chars.reserveCapacity(targetLength)

        // Guarantee at least one character from each enabled pool.
        for pool in pools where chars.count < targetLength {
            chars.append(pool[secureRandomInt(upperBound: pool.count)])
        }
        while chars.count < targetLength {
            chars.append(combined[secureRandomInt(upperBound: combined.count)])
        }

        // Fisher-Yates shuffle using SecRandomCopyBytes.
        for i in stride(from: chars.count - 1, through: 1, by: -1) {
            let j = secureRandomInt(upperBound: i + 1)
            chars.swapAt(i, j)
        }
        return String(chars)
    }

    private static func generatePassphrase(options: PasswordGeneratorOptions) -> String {
        let count = max(3, min(10, options.wordCount))
        var words: [String] = []
        words.reserveCapacity(count + 1)
        for _ in 0..<count {
            words.append(wordlist[secureRandomInt(upperBound: wordlist.count)])
        }
        if options.includeNumberInPassphrase {
            let number = 100 + secureRandomInt(upperBound: 900)
            let insertAt = secureRandomInt(upperBound: words.count + 1)
            words.insert(String(number), at: insertAt)
        }
        return words.joined(separator: options.separator)
    }

    private static func secureRandomInt(upperBound: Int) -> Int {
        precondition(upperBound > 0)
        let bound = UInt64(upperBound)
        let limit = UInt64.max - (UInt64.max % bound)
        var value: UInt64 = 0
        while true {
            let status = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt64>.size, &value)
            precondition(status == errSecSuccess, "SecRandomCopyBytes failed with status \(status)")
            if value < limit {
                return Int(value % bound)
            }
        }
    }
}
