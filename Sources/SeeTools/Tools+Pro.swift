/// Tools added for the smaller pro features (function tags, binary templates, IL levels). Kept in
/// one list so `ToolRegistry` needs one entry.
enum ProTools {
    static var specs: [ToolSpec] { FunctionTagTools.specs + TemplateTools.specs + ILTools.specs }
}
