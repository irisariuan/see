public import SeeCore

/// PE/COFF loader (M6 placeholder; implemented by the PE subsystem).
public enum PELoader {
    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        throw .unsupported("PE/COFF loading is not implemented yet")
    }
}
