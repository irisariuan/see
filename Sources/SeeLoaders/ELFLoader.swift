public import SeeCore

/// ELF loader (M6 placeholder; implemented by the ELF subsystem).
public enum ELFLoader {
    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        throw .unsupported("ELF loading is not implemented yet")
    }
}
