// Bridge between See (Swift) and the vendored Ghidra C++ engine.
//
// This file replaces what Ghidra's Java side normally provides to the decompiler process
// (ghidra_arch.cc / loadimage_ghidra.cc / database_ghidra.cc): an Architecture whose load image
// reads the caller's memory-mapped regions directly, a per-instance SLEIGH translator (the stock
// SleighArchitecture shares one translator per language process-wide, which is not thread-safe),
// and a token emitter that turns pretty-printed C into structured tokens instead of XML.

#include "see_ghidra.h"

#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "sleigh.hh"
#include "loadimage.hh"
#include "printlanguage.hh"
#include "prettyprint.hh"
#include "funcdata.hh"
#include "comment.hh"

#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>
#include <unordered_map>

using namespace ghidra;

namespace {

char *dupString(const std::string &s) {
  char *p = static_cast<char *>(std::malloc(s.size() + 1));
  std::memcpy(p, s.data(), s.size());
  p[s.size()] = 0;
  return p;
}

void setError(char **err, const std::string &msg) {
  if (err) *err = dupString(msg);
}

std::mutex gInitMutex;
bool gInitialized = false;

// MARK: Load image over caller-owned memory

struct Region {
  uint64_t vmaddr, vmsize;
  const uint8_t *data;
  uint64_t datasize;
  bool writable;
};

class SeeLoadImage : public LoadImage {
  std::vector<Region> regions;  // sorted by vmaddr
  std::string archType;
  AddrSpace *space = nullptr;

  const Region *find(uint64_t a) const {
    size_t lo = 0, hi = regions.size();
    while (lo < hi) {
      size_t mid = (lo + hi) / 2;
      if (regions[mid].vmaddr + regions[mid].vmsize <= a) lo = mid + 1;
      else hi = mid;
    }
    if (lo < regions.size() && regions[lo].vmaddr <= a && a < regions[lo].vmaddr + regions[lo].vmsize)
      return &regions[lo];
    return nullptr;
  }

public:
  SeeLoadImage(std::vector<Region> r, std::string type) : LoadImage("see"), regions(std::move(r)), archType(std::move(type)) {
    std::sort(regions.begin(), regions.end(), [](const Region &a, const Region &b) { return a.vmaddr < b.vmaddr; });
  }
  void attach(AddrSpace *s) { space = s; }
  bool isMapped(uint64_t a) const { return find(a) != nullptr; }

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    uint64_t a = addr.getOffset();
    int4 done = 0;
    bool any = false;
    while (done < size) {
      const Region *r = find(a + done);
      if (!r) { ptr[done++] = 0; continue; }
      any = true;
      uint64_t off = a + done - r->vmaddr;
      uint64_t avail = r->vmaddr + r->vmsize - (a + done);
      int4 n = (int4)std::min<uint64_t>(avail, (uint64_t)(size - done));
      for (int4 i = 0; i < n; ++i) {
        uint64_t o = off + i;
        ptr[done + i] = (r->data && o < r->datasize) ? r->data[o] : 0;
      }
      done += n;
    }
    if (!any) {
      std::ostringstream s;
      s << "Unable to load " << std::dec << size << " bytes at " << addr.getShortcut();
      addr.printRaw(s);
      throw DataUnavailError(s.str());
    }
  }

  void getReadonly(RangeList &list) const override {
    if (!space) return;
    for (const Region &r : regions) {
      if (r.writable || r.vmsize == 0) continue;
      list.insertRange(space, r.vmaddr, r.vmaddr + r.vmsize - 1);
    }
  }
  string getArchType(void) const override { return archType; }
  void adjustVma(long) override {}
};

// MARK: SLEIGH translator with p-code sanitising

/// Some specs model the zero register as a constant (e.g. AArch64 `stxr wzr, ...`), which yields
/// p-code that writes to the constant space. The decompiler cannot represent that and later
/// dereferences a missing input. Redirect such outputs to a scratch temporary (op count is
/// unchanged, so intra-instruction relative branches stay valid); dead-code elimination drops it.
class SanitizingEmit : public PcodeEmit {
  PcodeEmit &inner;
  AddrSpace *scratch;
public:
  SanitizingEmit(PcodeEmit &e, AddrSpace *u) : inner(e), scratch(u) {}
  void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    if (outvar != nullptr && outvar->space != nullptr && outvar->space->getType() == IPTR_CONSTANT && scratch != nullptr) {
      VarnodeData v;
      v.space = scratch;
      v.offset = 0x7ff00000;
      v.size = outvar->size;
      inner.dump(addr, opc, &v, vars, isize);
      return;
    }
    inner.dump(addr, opc, outvar, vars, isize);
  }
};

class SeeSleigh : public Sleigh {
public:
  SeeSleigh(LoadImage *ld, ContextDatabase *c_db) : Sleigh(ld, c_db) {}
  int4 oneInstruction(PcodeEmit &emit, const Address &baseaddr) const override {
    SanitizingEmit fixed(emit, getUniqueSpace());
    return Sleigh::oneInstruction(fixed, baseaddr);
  }
};

// MARK: Architecture with a private SLEIGH translator

class SeeArchitecture : public SleighArchitecture {
  std::vector<Region> pendingRegions;
  SeeSleigh *ownTranslator = nullptr;

protected:
  void buildLoader(DocumentStorage &store) override {
    collectSpecFiles(*errorstream);
    loader = new SeeLoadImage(std::move(pendingRegions), getTarget());
  }
  Translate *buildTranslator(DocumentStorage &store) override {
    // Never reuse SleighArchitecture's shared static translators: each instance owns its own.
    ownTranslator = new SeeSleigh(loader, context);
    return ownTranslator;
  }
  void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
  // Readable, C-style core type names (what Ghidra's Java side would otherwise supply).
  void buildCoreTypes(DocumentStorage &store) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("uint8_t", 1, TYPE_UINT, false);
    types->setCoreType("uint16_t", 2, TYPE_UINT, false);
    types->setCoreType("uint32_t", 4, TYPE_UINT, false);
    types->setCoreType("uint64_t", 8, TYPE_UINT, false);
    types->setCoreType("int8_t", 1, TYPE_INT, false);
    types->setCoreType("int16_t", 2, TYPE_INT, false);
    types->setCoreType("int32_t", 4, TYPE_INT, false);
    types->setCoreType("int64_t", 8, TYPE_INT, false);
    types->setCoreType("float", 4, TYPE_FLOAT, false);
    types->setCoreType("double", 8, TYPE_FLOAT, false);
    types->setCoreType("long double", 10, TYPE_FLOAT, false);
    types->setCoreType("float128", 16, TYPE_FLOAT, false);
    types->setCoreType("undefined", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("char16_t", 2, TYPE_INT, true);
    types->setCoreType("wchar_t", 4, TYPE_INT, true);
    types->cacheCoreTypes();
  }
  void postSpecFile(void) override {
    Architecture::postSpecFile();
    static_cast<SeeLoadImage *>(loader)->attach(getDefaultCodeSpace());
  }

public:
  SeeArchitecture(const std::string &target, std::vector<Region> regions, std::ostream *errs)
      : SleighArchitecture("see", target, errs), pendingRegions(std::move(regions)) {}
  ~SeeArchitecture() override {
    if (translate == ownTranslator) translate = nullptr;
    delete ownTranslator;
  }
  SeeLoadImage *image() const { return static_cast<SeeLoadImage *>(loader); }
};

// MARK: Disassembly / p-code capture

struct AsmCapture : public AssemblyEmit {
  std::string mnem, body;
  void dump(const Address &, const string &m, const string &b) override { mnem = m; body = b; }
};

struct PcodeCapture : public PcodeEmit {
  std::vector<see_pcodeop> ops;
  std::vector<see_varnode> inputs;
  static see_varnode conv(const VarnodeData &v) {
    see_varnode r;
    r.space = v.space ? v.space->getIndex() : -1;
    r.size = (int32_t)v.size;
    r.offset = v.offset;
    return r;
  }
  void dump(const Address &, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    see_pcodeop op;
    op.opcode = (uint32_t)opc;
    op.has_output = outvar != nullptr;
    op.output = outvar ? conv(*outvar) : see_varnode{-1, 0, 0};
    op.input_start = (uint32_t)inputs.size();
    op.input_count = (uint32_t)isize;
    for (int4 i = 0; i < isize; ++i) inputs.push_back(conv(vars[i]));
    ops.push_back(op);
  }
};

// MARK: Token emitter (installed under the pretty printer)

class TokenEmit : public Emit {
public:
  std::string text;
  std::vector<see_token> tokens;

  void add(uint8_t kind, syntax_highlight hl, const std::string &s, uint64_t addr = UINT64_MAX, uint64_t target = UINT64_MAX) {
    if (s.empty() && kind != SEE_TOK_NEWLINE) return;
    see_token t;
    t.kind = kind;
    t.color = (uint8_t)hl;
    t.indent = 0;
    t.text_offset = (uint32_t)text.size();
    t.text_length = (uint32_t)s.size();
    t.address = addr;
    t.target = target;
    text += s;
    tokens.push_back(t);
  }
  static uint64_t opAddr(const PcodeOp *op) { return op ? op->getAddr().getOffset() : UINT64_MAX; }

  int4 beginDocument(void) override { return 0; }
  void endDocument(int4) override {}
  int4 beginFunction(const Funcdata *) override { return 0; }
  void endFunction(int4) override {}
  int4 beginBlock(const FlowBlock *) override { return 0; }
  void endBlock(int4) override {}
  void tagLine(void) override { tagLine(indentlevel); }
  void tagLine(int4 indent) override {
    see_token t{};
    t.kind = SEE_TOK_NEWLINE;
    t.color = no_color;
    t.indent = (uint16_t)std::max(0, indent);
    t.text_offset = (uint32_t)text.size();
    t.text_length = 0;
    t.address = UINT64_MAX;
    t.target = UINT64_MAX;
    tokens.push_back(t);
  }
  int4 beginReturnType(const Varnode *) override { return 0; }
  void endReturnType(int4) override {}
  int4 beginVarDecl(const Symbol *) override { return 0; }
  void endVarDecl(int4) override {}
  int4 beginStatement(const PcodeOp *) override { return 0; }
  void endStatement(int4) override {}
  int4 beginFuncProto(void) override { return 0; }
  void endFuncProto(int4) override {}
  void tagVariable(const string &name, syntax_highlight hl, const Varnode *vn, const PcodeOp *op) override {
    uint64_t a = opAddr(op);
    if (a == UINT64_MAX && vn && vn->getDef()) a = vn->getDef()->getAddr().getOffset();
    // Globals carry their storage address so the UI can rename them as program symbols.
    uint64_t target = UINT64_MAX;
    if (hl == global_color && vn && vn->getSpace()->getType() == IPTR_PROCESSOR && vn->getSpace()->getName() != "register")
      target = vn->getOffset();
    add(hl == const_color ? SEE_TOK_CONST : SEE_TOK_VARIABLE, hl, name, a, target);
  }
  void tagOp(const string &name, syntax_highlight hl, const PcodeOp *op) override {
    add(hl == keyword_color ? SEE_TOK_KEYWORD : SEE_TOK_OP, hl, name, opAddr(op));
  }
  void tagFuncName(const string &name, syntax_highlight hl, const Funcdata *fd, const PcodeOp *op) override {
    add(SEE_TOK_FUNCNAME, hl, name, opAddr(op), fd ? fd->getAddress().getOffset() : UINT64_MAX);
  }
  void tagType(const string &name, syntax_highlight hl, const Datatype *) override { add(SEE_TOK_TYPE, hl, name); }
  void tagField(const string &name, syntax_highlight hl, const Datatype *, int4, const PcodeOp *op) override {
    add(SEE_TOK_FIELD, hl, name, opAddr(op));
  }
  void tagBitField(const string &name, syntax_highlight hl, const Datatype *, int4, const PcodeOp *op) override {
    add(SEE_TOK_FIELD, hl, name, opAddr(op));
  }
  void tagComment(const string &name, syntax_highlight hl, const AddrSpace *, uintb off) override {
    add(SEE_TOK_COMMENT, hl, name, off);
  }
  void tagLabel(const string &name, syntax_highlight hl, const AddrSpace *, uintb off) override {
    add(SEE_TOK_LABEL, hl, name, UINT64_MAX, off);
  }
  void tagCaseLabel(const string &name, syntax_highlight hl, const PcodeOp *op, uintb) override {
    add(SEE_TOK_CONST, hl, name, opAddr(op));
  }
  void print(const string &data, syntax_highlight hl) override {
    uint8_t kind = SEE_TOK_TEXT;
    if (hl == keyword_color) kind = SEE_TOK_KEYWORD;
    else if (hl == comment_color) kind = SEE_TOK_COMMENT;
    else if (hl == const_color) kind = SEE_TOK_CONST;
    else if (hl == type_color) kind = SEE_TOK_TYPE;
    add(kind, hl, data);
  }
  int4 openParen(const string &paren, int4 id) override { add(SEE_TOK_TEXT, no_color, paren); parenlevel++; return id; }
  void closeParen(const string &paren, int4) override { add(SEE_TOK_TEXT, no_color, paren); parenlevel--; }
  void setOutputStream(ostream *) override {}
  ostream *getOutputStream(void) const override { return nullptr; }
  bool emitsMarkup(void) const override { return true; }
};

} // namespace

// MARK: C ABI

struct see_arch {
  SeeArchitecture *arch = nullptr;
  std::ostringstream errs;
  AsmCapture asmCapture;
  PcodeCapture pcodeCapture;
  std::string scratchName;
  std::unordered_map<std::string, std::string> regNames;
};

extern "C" {

void see_free(void *ptr) { std::free(ptr); }

int see_library_init(const char *const *langdirs, int count, char **err) {
  std::lock_guard<std::mutex> lock(gInitMutex);
  try {
    if (!gInitialized) {
      std::vector<std::string> paths;
      for (int i = 0; i < count; ++i) paths.emplace_back(langdirs[i]);
      startDecompilerLibrary(paths);
      gInitialized = true;
    } else {
      for (int i = 0; i < count; ++i) SleighArchitecture::specpaths.addDir2Path(langdirs[i]);
    }
    // Parse all .ldefs now, under the lock, so worker threads only read the static tables.
    SleighArchitecture::getDescriptions();
    return 0;
  } catch (LowlevelError &e) {
    setError(err, e.explain);
  } catch (DecoderError &e) {
    setError(err, e.explain);
  } catch (std::exception &e) {
    setError(err, e.what());
  } catch (...) {
    setError(err, "unknown error during library init");
  }
  return -1;
}

char *see_list_languages(void) {
  std::lock_guard<std::mutex> lock(gInitMutex);
  std::string out;
  try {
    for (const LanguageDescription &d : SleighArchitecture::getDescriptions()) {
      if (d.isDeprecated()) continue;
      out += d.getId();
      out += '\n';
    }
  } catch (...) {
  }
  return dupString(out);
}

see_arch *see_arch_create(const char *langid, const see_region *regions, int nregions, char **err) {
  // Ghidra's spec parsers (bison-generated XML and p-code grammars) use global state, so
  // architecture construction is serialised. Decoding and decompiling run concurrently.
  std::lock_guard<std::mutex> lock(gInitMutex);
  auto *h = new see_arch();
  try {
    std::vector<Region> rs;
    rs.reserve(nregions);
    for (int i = 0; i < nregions; ++i)
      rs.push_back(Region{regions[i].vmaddr, regions[i].vmsize, regions[i].data, regions[i].datasize, regions[i].writable != 0});
    h->arch = new SeeArchitecture(langid, std::move(rs), &h->errs);
    DocumentStorage store;
    h->arch->init(store);
    // Keep decompiler output readable by default.
    h->arch->print->setMaxLineSize(100);
    // Install the token emitter under the pretty printer.
    auto *pp = dynamic_cast<EmitPrettyPrint *>(h->arch->print->getEmitter());
    if (pp) pp->setLowlevel(new TokenEmit());
    return h;
  } catch (LowlevelError &e) {
    setError(err, e.explain);
  } catch (DecoderError &e) {
    setError(err, e.explain);
  } catch (std::exception &e) {
    setError(err, e.what());
  } catch (...) {
    setError(err, "unknown error creating architecture");
  }
  delete h->arch;
  delete h;
  return nullptr;
}

void see_arch_destroy(see_arch *h) {
  if (!h) return;
  try { delete h->arch; } catch (...) {}
  delete h;
}

int see_arch_space_count(see_arch *h) { return h->arch->numSpaces(); }

int see_arch_space(see_arch *h, int index, see_space_info *out) {
  AddrSpace *s = h->arch->getSpace(index);
  if (!s) return -1;
  out->index = s->getIndex();
  out->type = (int32_t)s->getType();
  out->wordsize = (int32_t)s->getWordSize();
  out->addrsize = (int32_t)s->getAddrSize();
  out->name = s->getName().c_str();
  return 0;
}

int see_arch_default_code_space(see_arch *h) { return h->arch->getDefaultCodeSpace()->getIndex(); }

int see_arch_pointer_size(see_arch *h) { return h->arch->getDefaultDataSpace()->getAddrSize(); }

const char *see_arch_register_name(see_arch *h, int space, uint64_t offset, int32_t size) {
  AddrSpace *s = h->arch->getSpace(space);
  if (!s) return nullptr;
  std::string key = std::to_string(space) + ":" + std::to_string(offset) + ":" + std::to_string(size);
  auto it = h->regNames.find(key);
  if (it != h->regNames.end()) return it->second.empty() ? nullptr : it->second.c_str();
  std::string name;
  try { name = h->arch->translate->getRegisterName(s, offset, size); } catch (...) {}
  auto res = h->regNames.emplace(key, name);
  return res.first->second.empty() ? nullptr : res.first->second.c_str();
}

int see_decode(see_arch *h, uint64_t addr, uint32_t flags, see_insn *out) {
  std::memset(out, 0, sizeof(*out));
  if (!h->arch->image()->isMapped(addr)) {
    out->status = SEE_DECODE_UNMAPPED;
    return out->status;
  }
  Address a(h->arch->getDefaultCodeSpace(), addr);
  h->asmCapture.mnem.clear();
  h->asmCapture.body.clear();
  h->pcodeCapture.ops.clear();
  h->pcodeCapture.inputs.clear();
  try {
    int4 len;
    if (flags & SEE_DECODE_TEXT) {
      len = h->arch->translate->printAssembly(h->asmCapture, a);
    } else {
      len = h->arch->translate->instructionLength(a);
    }
    out->length = len;
    if (flags & SEE_DECODE_PCODE) {
      try {
        h->arch->translate->oneInstruction(h->pcodeCapture, a);
      } catch (UnimplError &e) {
        out->unimplemented = 1;
        h->pcodeCapture.ops.clear();
        h->pcodeCapture.inputs.clear();
      }
    }
    out->status = SEE_DECODE_OK;
  } catch (UnimplError &e) {
    out->status = SEE_DECODE_OK;
    out->unimplemented = 1;
    out->length = e.instruction_length;
  } catch (BadDataError &) {
    out->status = SEE_DECODE_BAD;
  } catch (DataUnavailError &) {
    out->status = SEE_DECODE_UNMAPPED;
  } catch (...) {
    out->status = SEE_DECODE_ERROR;
  }
  out->mnemonic = h->asmCapture.mnem.c_str();
  out->operands = h->asmCapture.body.c_str();
  out->ops = h->pcodeCapture.ops.data();
  out->op_count = (uint32_t)h->pcodeCapture.ops.size();
  out->inputs = h->pcodeCapture.inputs.data();
  out->input_count = (uint32_t)h->pcodeCapture.inputs.size();
  return out->status;
}

// MARK: Symbols

static Scope *globalScope(see_arch *h) { return h->arch->symboltab->getGlobalScope(); }

void see_arch_set_function(see_arch *h, uint64_t addr, const char *name) {
  try {
    Address a(h->arch->getDefaultCodeSpace(), addr);
    Scope *scope = globalScope(h);
    Funcdata *fd = scope->findFunction(a);
    if (fd) {
      if (fd->getName() == name) return;
      // Funcdata keeps its own copy of the name, so a rename re-creates the function symbol.
      bool noreturn = fd->getFuncProto().isNoReturn();
      scope->removeSymbol(fd->getSymbol());
      FunctionSymbol *sym = scope->addFunction(a, name);
      if (noreturn && sym) sym->getFunction()->getFuncProto().setNoReturn(true);
      return;
    }
    scope->addFunction(a, name);
  } catch (...) {
  }
}

void see_arch_set_label(see_arch *h, uint64_t addr, const char *name) {
  try {
    Address a(h->arch->getDefaultCodeSpace(), addr);
    globalScope(h)->addCodeLabel(a, name);
  } catch (...) {
  }
}

static void addData(see_arch *h, uint64_t addr, Datatype *ct, const char *name) {
  Address a(h->arch->getDefaultDataSpace(), addr);
  Scope *scope = globalScope(h);
  if (scope->queryContainer(a, 1, Address()) != nullptr) return;
  scope->addSymbol(name, ct, a, Address());
}

void see_arch_set_string(see_arch *h, uint64_t addr, uint32_t length, const char *name) {
  try {
    TypeFactory *types = h->arch->types;
    Datatype *ct = types->getTypeArray((int4)length + 1, types->getTypeChar(1));
    addData(h, addr, ct, name);
  } catch (...) {
  }
}

void see_arch_set_pointer(see_arch *h, uint64_t addr, const char *name) {
  try {
    TypeFactory *types = h->arch->types;
    int4 ps = h->arch->getDefaultDataSpace()->getAddrSize();
    Datatype *ct = types->getTypePointer(ps, types->getTypeCode(), h->arch->getDefaultDataSpace()->getWordSize());
    addData(h, addr, ct, name);
  } catch (...) {
  }
}

void see_arch_set_comment(see_arch *h, uint64_t func, uint64_t addr, const char *text) {
  try {
    Address f(h->arch->getDefaultCodeSpace(), func);
    Address a(h->arch->getDefaultCodeSpace(), addr);
    h->arch->commentdb->addCommentNoDuplicate(Comment::user2, f, a, text);
  } catch (...) {
  }
}

void see_arch_clear_comments(see_arch *h) {
  try {
    h->arch->commentdb->clear();
  } catch (...) {
  }
}

void see_arch_set_noreturn(see_arch *h, uint64_t addr, int noreturn) {
  try {
    Address a(h->arch->getDefaultCodeSpace(), addr);
    Funcdata *fd = globalScope(h)->findFunction(a);
    if (!fd) {
      FunctionSymbol *sym = globalScope(h)->addFunction(a, "");
      fd = sym ? sym->getFunction() : nullptr;
    }
    if (fd) fd->getFuncProto().setNoReturn(noreturn != 0);
  } catch (...) {
  }
}

void see_arch_set_limits(see_arch *h, uint32_t max_instructions, uint32_t max_jumptable_size) {
  if (max_instructions) h->arch->max_instructions = max_instructions;
  if (max_jumptable_size) h->arch->max_jumptable_size = max_jumptable_size;
}

// MARK: Decompile

see_decomp_result *see_decompile(see_arch *h, uint64_t addr, uint32_t flags, char **err) {
  Funcdata *fd = nullptr;
  try {
    Address a(h->arch->getDefaultCodeSpace(), addr);
    Scope *scope = globalScope(h);
    fd = scope->findFunction(a);
    if (!fd) {
      std::ostringstream nm;
      nm << "FUN_" << std::hex << addr;
      FunctionSymbol *sym = scope->addFunction(a, nm.str());
      fd = sym->getFunction();
    }
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);

    Action *act = h->arch->allacts.getCurrent();
    act->reset(*fd);
    int4 res = act->perform(*fd);
    if (res < 0) {
      setError(err, "decompilation did not complete");
      h->arch->clearAnalysis(fd);
      return nullptr;
    }

    auto *pp = dynamic_cast<EmitPrettyPrint *>(h->arch->print->getEmitter());
    TokenEmit *tokens = new TokenEmit();
    if (pp) pp->setLowlevel(tokens);  // fresh token sink for this function (old one deleted)
    h->arch->print->docFunction(fd);
    if (pp) pp->flush();

    auto *r = static_cast<see_decomp_result *>(std::calloc(1, sizeof(see_decomp_result)));
    r->text = dupString(tokens->text);
    r->text_length = (uint32_t)tokens->text.size();
    r->token_count = (uint32_t)tokens->tokens.size();
    r->tokens = static_cast<see_token *>(std::malloc(sizeof(see_token) * std::max<size_t>(1, tokens->tokens.size())));
    std::memcpy(r->tokens, tokens->tokens.data(), sizeof(see_token) * tokens->tokens.size());
    tokens->text.clear();
    tokens->tokens.clear();

    if (flags & SEE_DECOMP_HIGH_PCODE) {
      std::ostringstream s;
      for (auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it) {
        (*it)->printRaw(s);
        s << '\n';
      }
      r->pcode = dupString(s.str());
    }
    std::string warn = h->errs.str();
    if (!warn.empty()) {
      r->warnings = dupString(warn);
      h->errs.str("");
      h->errs.clear();
    }
    h->arch->clearAnalysis(fd);  // release per-function analysis memory
    return r;
  } catch (LowlevelError &e) {
    setError(err, e.explain);
  } catch (DecoderError &e) {
    setError(err, e.explain);
  } catch (std::exception &e) {
    setError(err, e.what());
  } catch (...) {
    setError(err, "unknown decompiler error");
  }
  try { if (fd) h->arch->clearAnalysis(fd); } catch (...) {}
  return nullptr;
}

void see_decomp_result_free(see_decomp_result *r) {
  if (!r) return;
  std::free(r->text);
  std::free(r->tokens);
  std::free(r->pcode);
  std::free(r->warnings);
  std::free(r);
}

} // extern "C"

// MARK: Emulation support (appended)

extern "C" {

int see_arch_register_lookup(see_arch *h, const char *name, see_varnode *out) {
  if (!h || !name || !out) return -1;
  try {
    const VarnodeData &v = h->arch->translate->getRegister(name);
    if (!v.space) return -1;
    *out = PcodeCapture::conv(v);
    return 0;
  } catch (...) {
    return -1;
  }
}

char *see_arch_register_list(see_arch *h) {
  if (!h) return nullptr;
  try {
    std::map<VarnodeData, std::string> regs;
    h->arch->translate->getAllRegisters(regs);
    std::string out;
    for (const auto &kv : regs) {
      if (!kv.first.space) continue;
      out += kv.second;
      out += '\t';
      out += std::to_string(kv.first.space->getIndex());
      out += '\t';
      out += std::to_string(kv.first.offset);
      out += '\t';
      out += std::to_string(kv.first.size);
      out += '\n';
    }
    return dupString(out);
  } catch (...) {
    return nullptr;
  }
}

uint64_t see_arch_space_id(see_arch *h, int index) {
  if (!h) return 0;
  AddrSpace *s = h->arch->getSpace(index);
  return s ? (uint64_t)(uintptr_t)s : 0;
}

int see_arch_stack_pointer(see_arch *h, see_varnode *out) {
  if (!h || !out) return -1;
  try {
    AddrSpace *st = h->arch->getStackSpace();
    if (!st || st->numSpacebase() == 0) return -1;
    *out = PcodeCapture::conv(st->getSpacebase(0));
    return 0;
  } catch (...) {
    return -1;
  }
}

int see_arch_return_address(see_arch *h, see_varnode *out) {
  if (!h || !out) return -1;
  const VarnodeData &v = h->arch->defaultReturnAddr;
  if (!v.space) return -1;
  *out = PcodeCapture::conv(v);
  return 0;
}

const char *see_arch_userop_name(see_arch *h, uint32_t index) {
  if (!h) return nullptr;
  try {
    UserPcodeOp *op = h->arch->userops.getOp(index);
    return op ? op->getName().c_str() : nullptr;
  } catch (...) {
    return nullptr;
  }
}

} // extern "C"
