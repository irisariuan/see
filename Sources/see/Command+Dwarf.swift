import ArgumentParser

struct Dwarf: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "dwarf", abstract: "Not implemented yet.")
    func run() async throws { throw ValidationError("'dwarf' is not implemented yet") }
}
