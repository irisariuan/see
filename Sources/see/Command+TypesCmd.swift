import ArgumentParser

struct TypesCmd: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "types", abstract: "Not implemented yet.")
    func run() async throws { throw ValidationError("'types' is not implemented yet") }
}
