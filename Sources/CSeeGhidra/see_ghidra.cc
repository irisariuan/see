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
#include "dynamic.hh"
#include "unionresolve.hh"
#include <functional>
#include <map>
#include <set>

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
/// The creation lock held by this thread inside `see_arch_create` (nullptr elsewhere). Lets the
/// .sla decode, which touches only per-instance state, run without it.
thread_local std::unique_lock<std::mutex> *tlsCreateLock = nullptr;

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

  /// Bytes that replace the regions' bytes over [overrideAddr, overrideAddr+overrideLen) while
  /// set (see_decode_bytes: decoding from an emulator's memory).
  const uint8_t *overrideData = nullptr;
  uint64_t overrideAddr = 0, overrideLen = 0;

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    uint64_t a = addr.getOffset();
    int4 done = 0;
    bool any = false;
    while (done < size) {
      if (overrideData && a + done - overrideAddr < overrideLen) {
        ptr[done] = overrideData[a + done - overrideAddr];
        ++done;
        any = true;
        continue;
      }
      const Region *r = find(a + done);
      if (!r) { ptr[done++] = 0; continue; }
      any = true;
      uint64_t off = a + done - r->vmaddr;
      uint64_t avail = r->vmaddr + r->vmsize - (a + done);
      int4 n = (int4)std::min<uint64_t>(avail, (uint64_t)(size - done));
      if (overrideData) n = 1;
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
  /// Decoding the compiled .sla (about 95% of engine construction) uses only this instance's
  /// symbol table, a local PackedDecode and zlib, so it runs outside the global creation lock:
  /// pools can construct engines in parallel. The XML spec and p-code snippet parsers (global
  /// bison state) still run under the lock.
  void initialize(DocumentStorage &store) override {
    std::unique_lock<std::mutex> *held = tlsCreateLock;
    if (held && held->owns_lock()) held->unlock();
    try {
      Sleigh::initialize(store);
    } catch (...) {
      if (held && !held->owns_lock()) held->lock();
      throw;
    }
    if (held && !held->owns_lock()) held->lock();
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
  // Parallel to `tokens`: the varnode / op the printer attached (data-flow export).
  std::vector<const Varnode *> tokenVarnodes;
  std::vector<const PcodeOp *> tokenOps;

  void add(uint8_t kind, syntax_highlight hl, const std::string &s, uint64_t addr = UINT64_MAX, uint64_t target = UINT64_MAX,
           const Varnode *vn = nullptr, const PcodeOp *op = nullptr) {
    if (s.empty() && kind != SEE_TOK_NEWLINE) return;
    tokenVarnodes.push_back(vn);
    tokenOps.push_back(op);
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
    tokenVarnodes.push_back(nullptr);
    tokenOps.push_back(nullptr);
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
    add(hl == const_color ? SEE_TOK_CONST : SEE_TOK_VARIABLE, hl, name, a, target, vn, op);
  }
  void tagOp(const string &name, syntax_highlight hl, const PcodeOp *op) override {
    add(hl == keyword_color ? SEE_TOK_KEYWORD : SEE_TOK_OP, hl, name, opAddr(op), UINT64_MAX, nullptr, op);
  }
  void tagFuncName(const string &name, syntax_highlight hl, const Funcdata *fd, const PcodeOp *op) override {
    add(SEE_TOK_FUNCNAME, hl, name, opAddr(op), fd ? fd->getAddress().getOffset() : UINT64_MAX, nullptr, op);
  }
  void tagType(const string &name, syntax_highlight hl, const Datatype *) override { add(SEE_TOK_TYPE, hl, name); }
  void tagField(const string &name, syntax_highlight hl, const Datatype *, int4, const PcodeOp *op) override {
    add(SEE_TOK_FIELD, hl, name, opAddr(op), UINT64_MAX, nullptr, op);
  }
  void tagBitField(const string &name, syntax_highlight hl, const Datatype *, int4, const PcodeOp *op) override {
    add(SEE_TOK_FIELD, hl, name, opAddr(op), UINT64_MAX, nullptr, op);
  }
  void tagComment(const string &name, syntax_highlight hl, const AddrSpace *, uintb off) override {
    add(SEE_TOK_COMMENT, hl, name, off);
  }
  void tagLabel(const string &name, syntax_highlight hl, const AddrSpace *, uintb off) override {
    add(SEE_TOK_LABEL, hl, name, UINT64_MAX, off);
  }
  void tagCaseLabel(const string &name, syntax_highlight hl, const PcodeOp *op, uintb) override {
    add(SEE_TOK_CONST, hl, name, opAddr(op), UINT64_MAX, nullptr, op);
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
  // architecture construction is serialised, except the .sla decode (see SeeSleigh::initialize).
  // Decoding and decompiling run concurrently.
  std::unique_lock<std::mutex> lock(gInitMutex);
  struct ScopedTLS {
    explicit ScopedTLS(std::unique_lock<std::mutex> *l) { tlsCreateLock = l; }
    ~ScopedTLS() { tlsCreateLock = nullptr; }
  } scoped(&lock);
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

static int decodeAt(see_arch *h, uint64_t addr, uint32_t flags, see_insn *out);

int see_decode(see_arch *h, uint64_t addr, uint32_t flags, see_insn *out) {
  std::memset(out, 0, sizeof(*out));
  if (!h->arch->image()->isMapped(addr)) {
    out->status = SEE_DECODE_UNMAPPED;
    return out->status;
  }
  return decodeAt(h, addr, flags, out);
}

int see_decode_bytes(see_arch *h, uint64_t addr, const uint8_t *bytes, uint32_t length, uint32_t flags, see_insn *out) {
  std::memset(out, 0, sizeof(*out));
  if (!bytes || length == 0) {
    out->status = SEE_DECODE_UNMAPPED;
    return out->status;
  }
  SeeLoadImage *img = h->arch->image();
  Address a(h->arch->getDefaultCodeSpace(), addr);
  auto *sl = dynamic_cast<const Sleigh *>(h->arch->translate);
  // The SLEIGH parse cache is keyed by address: drop it before (other bytes may be cached
  // there) and after (so image decodes do not see these bytes).
  if (sl) sl->invalidateCache(a, (int4)length);
  img->overrideData = bytes;
  img->overrideAddr = addr;
  img->overrideLen = length;
  int st = decodeAt(h, addr, flags, out);
  img->overrideData = nullptr;
  img->overrideLen = 0;
  if (sl) sl->invalidateCache(a, (int4)length);
  return st;
}

static int decodeAt(see_arch *h, uint64_t addr, uint32_t flags, see_insn *out) {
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

/// Reaches the decompiler's protected string cache (pointer-to-member obtained in a derived class).
struct SeeStringCache : public StringManagerUnicode {
  static map<Address, StringData> &cache(StringManager *m) {
    auto member = &SeeStringCache::stringMap;
    return m->*member;
  }
  using StringManager::StringData;
};

void see_arch_set_string(see_arch *h, uint64_t addr, uint32_t length, const char *name) {
  try {
    TypeFactory *types = h->arch->types;
    Datatype *ct = types->getTypeArray((int4)length + 1, types->getTypeChar(1));
    addData(h, addr, ct, name);
    // Length-delimited strings (Go `string`, Rust `&str`) are not NUL-terminated: prime the string
    // cache with exactly `length` bytes so literals do not run on into the next string.
    if (length > 0 && length < 4096 && h->arch->stringManager != nullptr) {
      Address a(h->arch->getDefaultDataSpace(), addr);
      vector<uint1> buf(length + 1);
      h->arch->loader->loadFill(buf.data(), (int4)length + 1, a);
      if (buf[length] != 0 && StringManager::checkCharacters(buf.data(), (int4)length, 1, false) >= 0) {
        buf[length] = 0;
        auto &entry = SeeStringCache::cache(h->arch->stringManager)[a];
        entry.isTruncated = false;
        entry.byteData = buf;
      }
    }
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

void see_arch_set_tail_call(see_arch *h, uint64_t func, uint64_t addr) {
  try {
    AddrSpace *spc = h->arch->getDefaultCodeSpace();
    Address f(spc, func);
    Funcdata *fd = globalScope(h)->findFunction(f);
    if (!fd) {
      std::ostringstream nm;
      nm << "FUN_" << std::hex << func;
      FunctionSymbol *sym = globalScope(h)->addFunction(f, nm.str());
      fd = sym ? sym->getFunction() : nullptr;
    }
    Address a(spc, addr);
    if (fd && !fd->getOverride().getPCodeOverride(a)) fd->getOverride().insertFlowOverride(a, "callreturn");
  } catch (...) {
  }
}

void see_arch_set_exception_edge(see_arch *h, uint64_t func, uint64_t site, uint64_t handler) {
  try {
    AddrSpace *spc = h->arch->getDefaultCodeSpace();
    Address f(spc, func);
    Funcdata *fd = globalScope(h)->findFunction(f);
    if (!fd) {
      std::ostringstream nm;
      nm << "FUN_" << std::hex << func;
      FunctionSymbol *sym = globalScope(h)->addFunction(f, nm.str());
      fd = sym ? sym->getFunction() : nullptr;
    }
    if (fd) fd->getOverride().insertExceptionEdge(Address(spc, site), Address(spc, handler));
  } catch (...) {
  }
}

void see_arch_set_limits(see_arch *h, uint32_t max_instructions, uint32_t max_jumptable_size) {
  if (max_instructions) h->arch->max_instructions = max_instructions;
  if (max_jumptable_size) h->arch->max_jumptable_size = max_jumptable_size;
}

void see_arch_set_volatile(see_arch *h, uint64_t start, uint64_t end) {
  try {
    AddrSpace *spc = h->arch->getDefaultDataSpace();
    uintb highest = spc->getHighest();
    if (end <= start || start > highest) return;
    uintb last = end - 1 > highest ? highest : end - 1;
    h->arch->symboltab->setPropertyRange(Varnode::volatil, Range(spc, start, last));
  } catch (...) {
  }
}

int see_arch_set_context(see_arch *h, const char *name, uint64_t start, uint64_t end, uint32_t value, char **err) {
  try {
    AddrSpace *spc = h->arch->getDefaultCodeSpace();
    uintb highest = spc->getHighest();
    if (start > highest) return 0;
    Address b(spc, start);
    // An invalid end address means "to the end of the space".
    Address e = (end == 0 || end > highest) ? Address() : Address(spc, end);
    if (!e.isInvalid() && end <= start) return 0;
    h->arch->context->setVariableRegion(name, b, e, value);
    return 0;
  } catch (LowlevelError &e) {
    setError(err, e.explain);
  } catch (std::exception &e) {
    setError(err, e.what());
  } catch (...) {
    setError(err, "unknown error setting context");
  }
  return -1;
}

// MARK: Equates
//
// A user equate names one constant read by one instruction (IDA's "Set Equate", Ghidra's
// equate table). The table is per engine and per function; see_decompile links each matching
// constant varnode to an EquateSymbol in the function's local scope after the actions ran, so
// PrintC::pushEquate prints the name (or -NAME, ~NAME, NAME+1 for transformed values). The
// symbols are dropped again before the next decompile of the function.

} // extern "C"

namespace {
template <typename Tag, typename Tag::type M> struct SeeEquateRob {
  friend typename Tag::type seeGet(Tag) { return M; }
};
struct SeeSetSymbolEntry { typedef void (Varnode::*type)(SymbolEntry *); friend type seeGet(SeeSetSymbolEntry); };
template struct SeeEquateRob<SeeSetSymbolEntry, &Varnode::setSymbolEntry>;
} // namespace

struct SeeEquate {
  uint64_t pc;
  uint64_t value;
  std::string name;
};

struct SeeEquateState {
  Architecture *arch = nullptr;
  std::map<uint64_t, std::vector<SeeEquate>> byFunction;
  std::map<uint64_t, std::vector<Symbol *>> added;  // symbols linked by the last decompile
};

static std::mutex gEquateMutex;
static std::unordered_map<see_arch *, SeeEquateState> gEquates;

static SeeEquateState &equateStateLocked(see_arch *h) {
  SeeEquateState &s = gEquates[h];
  if (s.arch != h->arch) {
    s = SeeEquateState();
    s.arch = h->arch;
  }
  return s;
}

/// Remove the equate symbols the last decompile of `fd` linked. Varnodes referring to them
/// must be gone (the function's analysis cleared, or never started).
static void seeDropEquates(see_arch *h, Funcdata *fd) {
  std::vector<Symbol *> syms;
  {
    std::lock_guard<std::mutex> lock(gEquateMutex);
    SeeEquateState &s = equateStateLocked(h);
    auto it = s.added.find(fd->getAddress().getOffset());
    if (it == s.added.end()) return;
    syms.swap(it->second);
    s.added.erase(it);
  }
  ScopeLocal *scope = fd->getScopeLocal();
  for (Symbol *sym : syms) {
    try { scope->removeSymbol(sym); } catch (...) {}
  }
}

/// Link the function's equates to the constants they name (after the actions, before printing).
static void seeApplyEquates(see_arch *h, Funcdata *fd) {
  std::vector<SeeEquate> list;
  uint64_t func = fd->getAddress().getOffset();
  {
    std::lock_guard<std::mutex> lock(gEquateMutex);
    SeeEquateState &s = equateStateLocked(h);
    auto it = s.byFunction.find(func);
    if (it == s.byFunction.end()) return;
    list = it->second;
  }
  ScopeLocal *scope = fd->getScopeLocal();
  AddrSpace *code = h->arch->getDefaultCodeSpace();
  std::vector<Symbol *> added;
  for (const SeeEquate &e : list) {
    Address a(code, e.pc);
    for (auto it = fd->beginOp(a); it != fd->endOp(a); ++it) {
      PcodeOp *op = it->second;
      if (op->isDead()) continue;
      for (int4 slot = 0; slot < op->numInput(); ++slot) {
        Varnode *vn = op->getIn(slot);
        if (!vn->isConstant() || vn->getSymbolEntry() != nullptr) continue;
        EquateSymbol probe(scope, e.name, Symbol::force_hex, e.value);
        if (!probe.isValueClose(vn->getOffset(), vn->getSize())) continue;
        DynamicHash dh;
        dh.uniqueHash(vn, fd);
        Address use = dh.getHash() != 0 ? dh.getAddress() : a;
        Symbol *sym = scope->addEquateSymbol(e.name, Symbol::force_hex, e.value, use, dh.getHash());
        scope->setAttribute(sym, Varnode::namelock);  // PrintC prints only name-locked equates
        (vn->*seeGet(SeeSetSymbolEntry()))(sym->getFirstWholeMap());
        added.push_back(sym);
      }
    }
  }
  if (added.empty()) return;
  std::lock_guard<std::mutex> lock(gEquateMutex);
  std::vector<Symbol *> &dst = equateStateLocked(h).added[func];
  dst.insert(dst.end(), added.begin(), added.end());
}

extern "C" {

void see_arch_add_equate(see_arch *h, uint64_t func, uint64_t pc, uint64_t value, const char *name) {
  if (!name || !*name) return;
  std::lock_guard<std::mutex> lock(gEquateMutex);
  equateStateLocked(h).byFunction[func].push_back(SeeEquate{pc, value, name});
}

void see_arch_clear_equates(see_arch *h) {
  std::map<uint64_t, std::vector<Symbol *>> added;
  {
    std::lock_guard<std::mutex> lock(gEquateMutex);
    SeeEquateState &s = equateStateLocked(h);
    s.byFunction.clear();
    added.swap(s.added);
  }
  AddrSpace *code = h->arch->getDefaultCodeSpace();
  for (auto &kv : added) {
    try {
      Funcdata *fd = globalScope(h)->findFunction(Address(code, kv.first));
      if (!fd) continue;
      if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
      for (Symbol *sym : kv.second) fd->getScopeLocal()->removeSymbol(sym);
    } catch (...) {
    }
  }
}

// MARK: Decompile

/// Export the high SSA def-use graph of `fd` and the per-token varnode/op links into `r`
/// (SEE_DECOMP_DATAFLOW). Call while the function's analysis is still alive.
static void seeExportDataFlow(Funcdata *fd, const TokenEmit &tokens, see_decomp_result *r) {
  std::map<const PcodeOp *, int32_t> opIds;
  std::map<const Varnode *, int32_t> vnIds;
  std::map<const HighVariable *, int32_t> highIds;
  std::vector<const PcodeOp *> ops;
  std::vector<const Varnode *> vns;
  for (auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it) {
    opIds.emplace(*it, (int32_t)ops.size());
    ops.push_back(*it);
  }
  auto vnId = [&](const Varnode *vn) -> int32_t {
    if (!vn) return -1;
    auto f = vnIds.find(vn);
    if (f != vnIds.end()) return f->second;
    int32_t id = (int32_t)vns.size();
    vnIds.emplace(vn, id);
    vns.push_back(vn);
    return id;
  };
  std::vector<see_df_op> outOps(ops.size());
  std::vector<int32_t> inputs;
  for (size_t i = 0; i < ops.size(); ++i) {
    const PcodeOp *op = ops[i];
    see_df_op &o = outOps[i];
    o.address = op->getAddr().getOffset();
    o.order = (uint32_t)op->getSeqNum().getOrder();
    o.opcode = (uint32_t)op->code();
    o.block = op->getParent() ? op->getParent()->getIndex() : -1;
    o.output = vnId(op->getOut());
    o.input_offset = (uint32_t)inputs.size();
    o.input_count = (uint32_t)op->numInput();
    o.target = UINT64_MAX;
    if (op->code() == CPUI_CALL || op->code() == CPUI_CALLIND) {
      // After analysis input 0 of a call is an fspec reference; the call spec has the callee.
      FuncCallSpecs *fc = fd->getCallSpecs(op);
      if (fc && !fc->getEntryAddress().isInvalid()) o.target = fc->getEntryAddress().getOffset();
      else if (op->code() == CPUI_CALL && op->numInput() > 0 && op->getIn(0)->getSpace()->getType() == IPTR_PROCESSOR)
        o.target = op->getIn(0)->getOffset();
    }
    for (int4 k = 0; k < op->numInput(); ++k) inputs.push_back(vnId(op->getIn(k)));
  }
  std::vector<int32_t> tokVn(tokens.tokens.size(), -1), tokOp(tokens.tokens.size(), -1);
  for (size_t i = 0; i < tokens.tokens.size(); ++i) {
    if (const Varnode *vn = tokens.tokenVarnodes[i]) tokVn[i] = vnId(vn);
    if (const PcodeOp *op = tokens.tokenOps[i]) {
      auto f = opIds.find(op);
      if (f != opIds.end()) tokOp[i] = f->second;
    }
  }
  std::vector<see_df_varnode> outVns(vns.size());
  for (size_t i = 0; i < vns.size(); ++i) {
    const Varnode *vn = vns[i];
    see_df_varnode &v = outVns[i];
    v.offset = vn->getOffset();
    v.size = (uint32_t)vn->getSize();
    v.space = (uint32_t)vn->getSpace()->getIndex();
    v.flags = (vn->isConstant() ? SEE_DFV_CONSTANT : 0) | (vn->isInput() ? SEE_DFV_INPUT : 0) |
              (vn->isPersist() ? SEE_DFV_PERSIST : 0) | (vn->isAddrTied() ? SEE_DFV_ADDRTIED : 0);
    v.def_op = -1;
    if (vn->isWritten()) {
      auto f = opIds.find(vn->getDef());
      if (f != opIds.end()) v.def_op = f->second;
    }
    v.high = -1;
    v.param = -1;
    try {
      const HighVariable *h = vn->getHigh();
      if (h) {
        auto f = highIds.find(h);
        if (f == highIds.end()) f = highIds.emplace(h, (int32_t)highIds.size()).first;
        v.high = f->second;
        Symbol *sym = h->getSymbol();
        if (sym && sym->getCategory() == Symbol::function_parameter) v.param = sym->getCategoryIndex();
      }
    } catch (...) {}
  }
  auto copy = [](const auto &vec) {
    using T = typename std::decay_t<decltype(vec)>::value_type;
    T *p = static_cast<T *>(std::malloc(sizeof(T) * std::max<size_t>(1, vec.size())));
    if (!vec.empty()) std::memcpy(p, vec.data(), sizeof(T) * vec.size());
    return p;
  };
  r->token_varnode = copy(tokVn);
  r->token_op = copy(tokOp);
  r->df_ops = copy(outOps);
  r->df_op_count = (uint32_t)outOps.size();
  r->df_inputs = copy(inputs);
  r->df_input_count = (uint32_t)inputs.size();
  r->df_varnodes = copy(outVns);
  r->df_varnode_count = (uint32_t)outVns.size();
}

/// Apply the `this` type recommended by see_arch_set_this_type (defined below).
void seeApplyThisHint(see_arch *h, Funcdata *fd);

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
    seeDropEquates(h, fd);

    Action *act = h->arch->allacts.getCurrent();
    act->reset(*fd);
    seeApplyThisHint(h, fd);
    int4 res = act->perform(*fd);
    if (res < 0) {
      setError(err, "decompilation did not complete");
      h->arch->clearAnalysis(fd);
      return nullptr;
    }
    seeApplyEquates(h, fd);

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
    if (flags & SEE_DECOMP_DATAFLOW) seeExportDataFlow(fd, *tokens, r);
    tokens->text.clear();
    tokens->tokens.clear();
    tokens->tokenVarnodes.clear();
    tokens->tokenOps.clear();

    if (flags & SEE_DECOMP_HIGH_PCODE) {
      // Basic blocks in order: "block N @ 0xSTART -> succ…", then one "0xADDR  op" line per
      // op (the address links the p-code view to the shared cursor).
      std::ostringstream s;
      const BlockGraph &graph = fd->getBasicBlocks();
      for (int4 i = 0; i < graph.getSize(); ++i) {
        const BlockBasic *b = static_cast<const BlockBasic *>(graph.getBlock(i));
        s << "block " << std::dec << b->getIndex();
        Address start = b->getStart();
        if (!start.isInvalid()) s << " @ 0x" << std::hex << start.getOffset();
        if (b->sizeOut() > 0) {
          s << " ->";
          for (int4 o = 0; o < b->sizeOut(); ++o) s << ' ' << std::dec << b->getOut(o)->getIndex();
        }
        s << '\n';
        for (auto it = b->beginOp(); it != b->endOp(); ++it) {
          s << "0x" << std::hex << (*it)->getAddr().getOffset() << "  " << std::dec;
          (*it)->printRaw(s);
          s << '\n';
        }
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
  std::free(r->token_varnode);
  std::free(r->token_op);
  std::free(r->df_ops);
  std::free(r->df_inputs);
  std::free(r->df_varnodes);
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

// MARK: User types (SeeTypes, appended)
//
// Everything below is driven by SeeTypes.TypeArchive through GhidraBackend.sync. Structures,
// unions and enums are built through the TypeFactory's own XML decoder (the only public path
// that accepts explicit field offsets, sizes and bitfields); the XML is produced with Ghidra's
// encoder so the format always matches the vendored version.

namespace {

/// What was pushed into one architecture, so see_arch_reset_user_types can undo it.
struct SeeUserTypeState {
  SeeArchitecture *arch = nullptr;
  std::set<uint64_t> protoFuncs;
  std::map<uint64_t, std::set<std::string>> lockedLocals;
  std::map<uint64_t, std::set<std::string>> resizedLocals;  // re-created at a new size: removed on reset
  struct PrevSym { std::string name; Datatype *type; };
  std::map<uint64_t, std::vector<PrevSym>> globals;  // typed global → data symbols it replaced
  struct ThisHint { Datatype *type; std::string model; };
  std::map<uint64_t, ThisHint> thisHints;            // function → recommended `this` type
};

std::mutex gUserTypeMutex;
std::unordered_map<see_arch *, SeeUserTypeState> gUserTypes;

SeeUserTypeState &userTypeState(see_arch *h) {
  std::lock_guard<std::mutex> lock(gUserTypeMutex);
  SeeUserTypeState &s = gUserTypes[h];
  if (s.arch != h->arch) {  // a recycled handle: forget what the previous architecture had
    s = SeeUserTypeState();
    s.arch = h->arch;
  }
  return s;
}

Datatype *seeDecodeXml(see_arch *h, const std::string &xml) {
  // The XML parser shares state with the parsers used during engine creation.
  std::lock_guard<std::mutex> lock(gInitMutex);
  std::istringstream in(xml);
  XmlDecode decoder(h->arch);
  decoder.ingestStream(in);
  return h->arch->types->decodeType(decoder);
}

template <typename F> int seeGuard(char **err, F body) {
  try {
    return body();
  } catch (LowlevelError &e) {
    setError(err, e.explain);
  } catch (DecoderError &e) {
    setError(err, e.explain);
  } catch (std::exception &e) {
    setError(err, e.what());
  } catch (...) {
    setError(err, "unknown engine error");
  }
  return -1;
}

/// Run the decompiler's actions on a function, leaving its high-level state in place.
/// Engine warnings produced by this internal run are discarded.
Funcdata *seeAnalyze(see_arch *h, uint64_t addr, char **err) {
  Address a(h->arch->getDefaultCodeSpace(), addr);
  Scope *scope = h->arch->symboltab->getGlobalScope();
  Funcdata *fd = scope->findFunction(a);
  if (!fd) {
    std::ostringstream nm;
    nm << "FUN_" << std::hex << addr;
    fd = scope->addFunction(a, nm.str())->getFunction();
  }
  std::string savedWarnings = h->errs.str();
  if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
  Action *act = h->arch->allacts.getCurrent();
  act->reset(*fd);
  seeApplyThisHint(h, fd);
  int4 res = act->perform(*fd);
  h->errs.str(savedWarnings);
  h->errs.clear();
  h->errs.seekp(0, std::ios_base::end);
  if (res < 0) {
    setError(err, "decompilation did not complete");
    h->arch->clearAnalysis(fd);
    return nullptr;
  }
  return fd;
}

Symbol *seeFindLocal(Funcdata *fd, const char *name) {
  std::vector<Symbol *> res;
  fd->getScopeLocal()->findByName(name, res);
  return res.empty() ? nullptr : res[0];
}

HighVariable *seeHigh(Varnode *vn) {
  if (vn == nullptr || vn->isAnnotation()) return nullptr;
  try { return vn->getHigh(); } catch (...) { return nullptr; }
}

uint32_t seeTypeFlags(Datatype *t) {
  if (t == nullptr) return 0;
  uint32_t f = 0;
  switch (t->getMetatype()) {
    case TYPE_FLOAT: f |= SEE_ACCESS_FLOAT; break;
    case TYPE_PTR: f |= SEE_ACCESS_POINTER; break;
    case TYPE_INT: f |= t->isCharPrint() ? SEE_ACCESS_CHAR : SEE_ACCESS_SIGNED; break;
    case TYPE_UINT: f |= t->isCharPrint() ? SEE_ACCESS_CHAR : SEE_ACCESS_UNSIGNED; break;
    default: break;
  }
  return f;
}

/// How a loaded value is used: dereferenced (pointer) or fed to floating point ops.
uint32_t seeUseFlags(Varnode *vn, int depth = 0) {
  if (vn == nullptr || depth > 3) return 0;
  uint32_t f = 0;
  for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
    PcodeOp *op = *it;
    OpCode c = op->code();
    // INT2FLOAT reads an integer; every other floating point op reads floating point.
    if (op->getOpcode()->isFloatingPointOp() && c != CPUI_FLOAT_INT2FLOAT) f |= SEE_ACCESS_FLOAT;
    if ((c == CPUI_LOAD || c == CPUI_STORE) && op->getIn(1) == vn) f |= SEE_ACCESS_POINTER;
    if ((c == CPUI_PTRADD || c == CPUI_PTRSUB) && op->getIn(0) == vn) f |= SEE_ACCESS_POINTER;
    if ((c == CPUI_COPY || c == CPUI_CAST || c == CPUI_MULTIEQUAL) && op->getOut())
      f |= seeUseFlags(op->getOut(), depth + 1) & (SEE_ACCESS_FLOAT | SEE_ACCESS_POINTER);
    if (c == CPUI_INT_ADD && op->getOut())  // base + offset that is then dereferenced
      f |= seeUseFlags(op->getOut(), depth + 1) & SEE_ACCESS_POINTER;
  }
  return f;
}

uint32_t seeDefFlags(Varnode *vn) {
  for (int depth = 0; vn != nullptr && vn->isWritten() && depth < 4; ++depth) {
    PcodeOp *def = vn->getDef();
    // FLOAT_TRUNC and the comparisons produce integers/booleans.
    OpCode dc = def->code();
    if (def->getOpcode()->isFloatingPointOp() && dc != CPUI_FLOAT_TRUNC && dc != CPUI_FLOAT_EQUAL && dc != CPUI_FLOAT_NOTEQUAL &&
        dc != CPUI_FLOAT_LESS && dc != CPUI_FLOAT_LESSEQUAL && dc != CPUI_FLOAT_NAN) return SEE_ACCESS_FLOAT;
    if (def->code() != CPUI_COPY && def->code() != CPUI_CAST) return 0;
    vn = def->getIn(0);
  }
  return 0;
}

int64_t seeSignedConst(Varnode *vn) {
  uintb v = vn->getOffset();
  int4 sz = vn->getSize();
  if (sz < 8) {
    uintb sign = (uintb)1 << (sz * 8 - 1);
    v &= calc_mask(sz);
    if (v & sign) return (int64_t)(v | ~calc_mask(sz));
  }
  return (int64_t)v;
}

} // namespace

extern "C" {

see_dtype *see_type_base(see_arch *h, int32_t kind, int32_t size) {
  try {
    TypeFactory *t = h->arch->types;
    Datatype *ct = nullptr;
    switch (kind) {
      case SEE_TYPE_VOID: ct = t->getTypeVoid(); break;
      case SEE_TYPE_BOOL: ct = t->getBase(size > 0 ? size : 1, TYPE_BOOL); break;
      case SEE_TYPE_INT: ct = t->getBase(size, TYPE_INT); break;
      case SEE_TYPE_UINT: ct = t->getBase(size, TYPE_UINT); break;
      case SEE_TYPE_FLOAT: ct = t->getBase(size, TYPE_FLOAT); break;
      case SEE_TYPE_CHAR: ct = t->getTypeChar(size > 0 ? size : 1); break;
      case SEE_TYPE_UNKNOWN: ct = t->getBase(size > 0 ? size : 1, TYPE_UNKNOWN); break;
      case SEE_TYPE_CODE: ct = t->getTypeCode(); break;
      default: return nullptr;
    }
    return reinterpret_cast<see_dtype *>(ct);
  } catch (...) {
    return nullptr;
  }
}

see_dtype *see_type_find(see_arch *h, const char *name, uint64_t id) {
  try {
    TypeFactory *t = h->arch->types;
    Datatype *ct = id == 0 ? t->findByName(name) : nullptr;
    if (id != 0) {
      std::ostringstream s;
      XmlEncode enc(s, false);
      enc.openElement(ELEM_TYPEREF);
      enc.writeString(ATTRIB_NAME, name);
      enc.writeUnsignedInteger(ATTRIB_ID, id);
      enc.closeElement(ELEM_TYPEREF);
      try { ct = seeDecodeXml(h, s.str()); } catch (...) { ct = nullptr; }
    }
    return reinterpret_cast<see_dtype *>(ct);
  } catch (...) {
    return nullptr;
  }
}

see_dtype *see_type_pointer(see_arch *h, see_dtype *to, int32_t size) {
  if (!to) return nullptr;
  try {
    AddrSpace *data = h->arch->getDefaultDataSpace();
    int4 sz = size > 0 ? size : data->getAddrSize();
    return reinterpret_cast<see_dtype *>(h->arch->types->getTypePointer(sz, reinterpret_cast<Datatype *>(to), data->getWordSize()));
  } catch (...) {
    return nullptr;
  }
}

see_dtype *see_type_array(see_arch *h, see_dtype *elem, int32_t count) {
  if (!elem || count <= 0) return nullptr;
  try {
    return reinterpret_cast<see_dtype *>(h->arch->types->getTypeArray(count, reinterpret_cast<Datatype *>(elem)));
  } catch (...) {
    return nullptr;
  }
}

see_dtype *see_type_typedef(see_arch *h, see_dtype *base, const char *name, uint64_t id, char **err) {
  if (!base) { setError(err, "typedef of a missing type"); return nullptr; }
  Datatype *res = nullptr;
  seeGuard(err, [&] {
    res = h->arch->types->getTypedef(reinterpret_cast<Datatype *>(base), name, id, 0);
    return 0;
  });
  return reinterpret_cast<see_dtype *>(res);
}

see_dtype *see_type_enum(see_arch *h, const char *name, uint64_t id, int32_t size, int is_signed,
                         const char *const *names, const int64_t *values, int32_t count, char **err) {
  Datatype *res = nullptr;
  seeGuard(err, [&] {
    std::ostringstream s;
    XmlEncode enc(s, false);
    enc.openElement(ELEM_TYPE);
    enc.writeString(ATTRIB_NAME, name);
    if (id) enc.writeUnsignedInteger(ATTRIB_ID, id);
    enc.writeSignedInteger(ATTRIB_SIZE, size);
    enc.writeString(ATTRIB_METATYPE, is_signed ? "enum_int" : "enum_uint");
    for (int32_t i = 0; i < count; ++i) {
      enc.openElement(ELEM_VAL);
      enc.writeString(ATTRIB_NAME, names[i]);
      enc.writeSignedInteger(ATTRIB_VALUE, values[i]);
      enc.closeElement(ELEM_VAL);
    }
    enc.closeElement(ELEM_TYPE);
    res = seeDecodeXml(h, s.str());
    return 0;
  });
  return reinterpret_cast<see_dtype *>(res);
}

see_dtype *see_type_declare_struct(see_arch *h, const char *name, uint64_t id, int is_union, char **err) {
  Datatype *res = nullptr;
  seeGuard(err, [&] {
    std::ostringstream s;
    XmlEncode enc(s, false);
    enc.openElement(ELEM_TYPE);
    enc.writeString(ATTRIB_NAME, name);
    if (id) enc.writeUnsignedInteger(ATTRIB_ID, id);
    enc.writeSignedInteger(ATTRIB_SIZE, 0);
    enc.writeString(ATTRIB_METATYPE, is_union ? "union" : "struct");
    enc.writeBool(ATTRIB_INCOMPLETE, true);
    enc.closeElement(ELEM_TYPE);
    res = seeDecodeXml(h, s.str());
    return 0;
  });
  return reinterpret_cast<see_dtype *>(res);
}

int see_type_define_struct(see_arch *h, see_dtype *st, int32_t size, int32_t alignment,
                           const see_field *fields, int32_t count, char **err) {
  if (!st) { setError(err, "missing structure"); return -1; }
  return seeGuard(err, [&] {
    Datatype *ct = reinterpret_cast<Datatype *>(st);
    bool isUnion = ct->getMetatype() == TYPE_UNION;
    if (ct->getMetatype() != TYPE_STRUCT && !isUnion) throw LowlevelError("not a structure: " + ct->getName());
    if (!ct->isIncomplete()) return 0;  // already defined under this id
    std::ostringstream s;
    XmlEncode enc(s, false);
    enc.openElement(ELEM_TYPE);
    enc.writeString(ATTRIB_NAME, ct->getName());
    enc.writeUnsignedInteger(ATTRIB_ID, ct->getId());
    enc.writeSignedInteger(ATTRIB_SIZE, size);
    enc.writeString(ATTRIB_METATYPE, isUnion ? "union" : "struct");
    if (alignment > 0) enc.writeSignedInteger(ATTRIB_ALIGNMENT, alignment);
    for (int32_t i = 0; i < count; ++i) {
      const see_field &f = fields[i];
      if (!f.type) throw LowlevelError(std::string("missing type for field ") + (f.name ? f.name : "?"));
      if (f.bit_size > 0 && !isUnion) {
        enc.openElement(ELEM_BITFIELD);
        enc.writeString(ATTRIB_NAME, f.name);
        enc.writeSignedInteger(ATTRIB_ID, 0x10000 + i);
        enc.writeSignedInteger(ATTRIB_OFFSET, f.offset + f.bit_offset / 8);
        enc.writeSignedInteger(ATTRIB_SIZE, f.bit_size);
        enc.writeSignedInteger(ATTRIB_FIRST, f.bit_offset % 8);
        reinterpret_cast<Datatype *>(f.type)->encodeRef(enc);
        enc.closeElement(ELEM_BITFIELD);
      } else {
        enc.openElement(ELEM_FIELD);
        enc.writeString(ATTRIB_NAME, f.name);
        enc.writeSignedInteger(ATTRIB_OFFSET, isUnion ? 0 : f.offset);
        reinterpret_cast<Datatype *>(f.type)->encodeRef(enc);
        enc.closeElement(ELEM_FIELD);
      }
    }
    enc.closeElement(ELEM_TYPE);
    seeDecodeXml(h, s.str());
    return 0;
  });
}

see_dtype *see_type_function(see_arch *h, see_dtype *ret, see_dtype *const *params, int32_t count,
                             int variadic, const char *model, char **err) {
  Datatype *res = nullptr;
  seeGuard(err, [&] {
    PrototypePieces p;
    p.model = (model && *model) ? h->arch->getModel(model) : nullptr;
    if (!p.model) p.model = h->arch->defaultfp;
    p.outtype = ret ? reinterpret_cast<Datatype *>(ret) : h->arch->types->getTypeVoid();
    for (int32_t i = 0; i < count; ++i) {
      p.intypes.push_back(reinterpret_cast<Datatype *>(params[i]));
      p.innames.push_back("");
    }
    p.firstVarArgSlot = variadic ? count : -1;
    res = h->arch->types->getTypeCode(p);
    return 0;
  });
  return reinterpret_cast<see_dtype *>(res);
}

int32_t see_type_size(see_dtype *t) { return t ? reinterpret_cast<Datatype *>(t)->getSize() : 0; }

int see_arch_set_prototype(see_arch *h, uint64_t func, const char *model, see_dtype *ret,
                           see_dtype *const *params, const char *const *names, int32_t count,
                           int variadic, char **err) {
  return seeGuard(err, [&] {
    Address a(h->arch->getDefaultCodeSpace(), func);
    Scope *scope = globalScope(h);
    Funcdata *fd = scope->findFunction(a);
    if (!fd) {
      std::ostringstream nm;
      nm << "FUN_" << std::hex << func;
      fd = scope->addFunction(a, nm.str())->getFunction();
    }
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    PrototypePieces p;
    p.model = (model && *model) ? h->arch->getModel(model) : nullptr;
    if (model && *model && !p.model) throw LowlevelError(std::string("unknown calling convention: ") + model);
    if (!p.model) p.model = h->arch->defaultfp;
    p.name = fd->getName();
    p.outtype = ret ? reinterpret_cast<Datatype *>(ret) : h->arch->types->getTypeVoid();
    for (int32_t i = 0; i < count; ++i) {
      if (!params[i]) throw LowlevelError("missing parameter type");
      p.intypes.push_back(reinterpret_cast<Datatype *>(params[i]));
      p.innames.push_back(names && names[i] ? names[i] : "");
    }
    p.firstVarArgSlot = variadic ? count : -1;
    FuncProto &proto = fd->getFuncProto();
    bool noreturn = proto.isNoReturn();
    proto.setModel(p.model);
    proto.updateAllTypes(p);
    proto.setInputLock(true);
    proto.setOutputLock(true);
    proto.setNoReturn(noreturn);
    userTypeState(h).protoFuncs.insert(func);
    return 0;
  });
}

int see_arch_set_global_type(see_arch *h, uint64_t addr, see_dtype *type, const char *name, char **err) {
  if (!type) { setError(err, "missing type"); return -1; }
  return seeGuard(err, [&] {
    Datatype *ct = reinterpret_cast<Datatype *>(type);
    Address a(h->arch->getDefaultDataSpace(), addr);
    Scope *scope = globalScope(h);
    SeeUserTypeState &st = userTypeState(h);
    bool ours = st.globals.count(addr) != 0;
    std::vector<SeeUserTypeState::PrevSym> replaced;
    for (int guard = 0; guard < 64; ++guard) {
      MapEntry *e = scope->findOverlap(a, ct->getSize() > 0 ? ct->getSize() : 1);
      if (!e) break;
      Symbol *s = e->getSymbol();
      if (dynamic_cast<FunctionSymbol *>(s) || dynamic_cast<LabSymbol *>(s))
        throw LowlevelError("a function or code label overlaps " + s->getName());
      if (!ours && e->getAddr() == a) replaced.push_back({s->getName(), s->getType()});
      scope->removeSymbol(s);
    }
    std::string nm = (name && *name) ? name : "";
    if (nm.empty()) {
      std::ostringstream s;
      s << "g_" << std::hex << addr;
      nm = s.str();
    }
    SymbolEntry *entry = scope->addSymbol(nm, ct, a, Address());
    scope->setAttribute(entry->getSymbol(), Varnode::typelock | Varnode::namelock);
    if (!ours) st.globals[addr] = replaced;
    return 0;
  });
}

int see_arch_set_variable_type(see_arch *h, uint64_t func, const char *name, see_dtype *type, char **err) {
  if (!type || !name) { setError(err, "missing type or name"); return -1; }
  Funcdata *fd = nullptr;
  int rc = seeGuard(err, [&] {
    Datatype *ct = reinterpret_cast<Datatype *>(type);
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    Symbol *sym = seeFindLocal(fd, name);
    if (!sym) {
      std::ostringstream s;
      s << "no variable named '" << name << "' in " << fd->getName();
      throw LowlevelError(s.str());
    }
    FuncProto &proto = fd->getFuncProto();
    if (sym->getCategory() == Symbol::function_parameter) {
      // Commit the recovered parameter list with this one parameter retyped.
      int4 index = sym->getCategoryIndex();
      PrototypePieces p;
      p.model = h->arch->getModel(proto.getModelName());
      if (!p.model) p.model = h->arch->defaultfp;
      p.name = fd->getName();
      p.outtype = proto.getOutputType();
      int4 n = proto.numParams();
      for (int4 i = 0; i < n; ++i) {
        ProtoParameter *param = proto.getParam(i);
        p.intypes.push_back(i == index ? ct : param->getType());
        p.innames.push_back(param->getName());
      }
      if (index >= n) throw LowlevelError("parameter index out of range");
      p.firstVarArgSlot = proto.isDotdotdot() ? n : -1;
      bool outLocked = proto.isOutputLocked();
      bool noreturn = proto.isNoReturn();
      h->arch->clearAnalysis(fd);
      proto.setModel(p.model);
      proto.updateAllTypes(p);
      proto.setInputLock(true);
      proto.setOutputLock(outLocked);
      proto.setNoReturn(noreturn);
      userTypeState(h).protoFuncs.insert(func);
    } else {
      Scope *scope = fd->getScopeLocal();
      SymbolEntry *e = sym->numEntries() > 0 ? sym->getMapEntry(0) : nullptr;
      bool resized = false;
      if (e && !e->isDynamic() && ct->getSize() != e->getSize()) {
        // A register variable of another size: re-create the symbol over the same storage, so
        // a narrower type takes the low part and a wider one merges the following bytes.
        Address a = static_cast<MapEntry *>(e)->getAddr();
        AddrSpace *sp = a.getSpace();
        if ((sp->getType() == IPTR_PROCESSOR || sp->getType() == IPTR_INTERNAL) && sp != h->arch->getDefaultDataSpace()) {
          if (sp->isBigEndian() && ct->getSize() < e->getSize()) a = a + (e->getSize() - ct->getSize());
          Address use = e->getFirstUseAddress();
          std::string nm = sym->getName();
          scope->removeSymbol(sym);
          SymbolEntry *ne = scope->addSymbol(nm, ct, a, use.isInvalid() ? Address() : use);
          scope->setAttribute(ne->getSymbol(), Varnode::typelock | Varnode::namelock);
          userTypeState(h).resizedLocals[func].insert(nm);
          resized = true;
        }
      }
      if (!resized) {
        if (e && e->isDynamic() && ct->getSize() != e->getSize())
          throw LowlevelError("a temporary without fixed storage keeps its size; split it or retype the value it is copied to");
        scope->retypeSymbol(sym, ct);
        scope->setAttribute(sym, Varnode::typelock | Varnode::namelock);
        userTypeState(h).lockedLocals[func].insert(name);
      }
      h->arch->clearAnalysis(fd);
    }
    fd = nullptr;
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc;
}

void see_arch_reset_user_types(see_arch *h) {
  SeeUserTypeState &st = userTypeState(h);
  Scope *g = globalScope(h);
  for (uint64_t f : st.protoFuncs) {
    try {
      Funcdata *fd = g->findFunction(Address(h->arch->getDefaultCodeSpace(), f));
      if (!fd) continue;
      FuncProto &proto = fd->getFuncProto();
      bool noreturn = proto.isNoReturn();
      proto.setInputLock(false);
      proto.setOutputLock(false);
      proto.setModelLock(false);
      proto.setDotdotdot(false);
      if (proto.getModelName() != h->arch->defaultfp->getName()) proto.setModel(h->arch->defaultfp);
      proto.setNoReturn(noreturn);
      h->arch->clearAnalysis(fd);
    } catch (...) {
    }
  }
  for (auto &kv : st.lockedLocals) {
    try {
      Funcdata *fd = g->findFunction(Address(h->arch->getDefaultCodeSpace(), kv.first));
      if (!fd) continue;
      for (const std::string &nm : kv.second) {
        std::vector<Symbol *> res;
        fd->getScopeLocal()->findByName(nm, res);
        for (Symbol *s : res) fd->getScopeLocal()->clearAttribute(s, Varnode::typelock | Varnode::namelock);
      }
      h->arch->clearAnalysis(fd);
    } catch (...) {
    }
  }
  for (auto &kv : st.resizedLocals) {
    try {
      Funcdata *fd = g->findFunction(Address(h->arch->getDefaultCodeSpace(), kv.first));
      if (!fd) continue;
      for (const std::string &nm : kv.second) {
        std::vector<Symbol *> res;
        fd->getScopeLocal()->findByName(nm, res);
        for (Symbol *s : res) fd->getScopeLocal()->removeSymbol(s);
      }
      h->arch->clearAnalysis(fd);
    } catch (...) {
    }
  }
  for (auto &kv : st.globals) {
    try {
      Address a(h->arch->getDefaultDataSpace(), kv.first);
      SymbolEntry *e = g->findAddr(a, Address());
      if (e) g->removeSymbol(e->getSymbol());
      for (auto &prev : kv.second) {
        if (g->queryContainer(a, 1, Address()) != nullptr) break;
        g->addSymbol(prev.name, prev.type, a, Address());
      }
    } catch (...) {
    }
  }
  for (auto &kv : st.thisHints) {
    try {
      Funcdata *fd = g->findFunction(Address(h->arch->getDefaultCodeSpace(), kv.first));
      if (fd) fd->getScopeLocal()->clearTypeRecommendations();
    } catch (...) {
    }
  }
  st.protoFuncs.clear();
  st.lockedLocals.clear();
  st.resizedLocals.clear();
  st.globals.clear();
  st.thisHints.clear();
}

int see_arch_set_this_type(see_arch *h, uint64_t func, see_dtype *type, const char *model, char **err) {
  if (!type) { setError(err, "missing type"); return -1; }
  return seeGuard(err, [&] {
    Datatype *dt = reinterpret_cast<Datatype *>(type);
    if (dt->getMetatype() != TYPE_PTR) throw LowlevelError("this type must be a pointer");
    userTypeState(h).thisHints[func] = SeeUserTypeState::ThisHint{dt, model ? model : ""};
    return 0;
  });
}

void seeApplyThisHint(see_arch *h, Funcdata *fd) {
  SeeUserTypeState &st = userTypeState(h);
  if (st.thisHints.empty()) return;
  auto it = st.thisHints.find(fd->getAddress().getOffset());
  if (it == st.thisHints.end()) return;
  try {
    FuncProto &proto = fd->getFuncProto();
    if (proto.isInputLocked()) return;  // a signature says what the parameters are
    ProtoModel *model = it->second.model.empty() ? nullptr : h->arch->getModel(it->second.model);
    if (!model) model = h->arch->getModel(proto.getModelName());
    if (!model) model = h->arch->defaultfp;
    PrototypePieces pieces;
    pieces.model = model;
    pieces.firstVarArgSlot = -1;
    pieces.outtype = h->arch->types->getTypeVoid();
    pieces.intypes.push_back(it->second.type);
    std::vector<ParameterPieces> res;
    model->assignParameterStorage(pieces, res, true);
    for (size_t i = 1; i < res.size(); ++i) {
      if ((res[i].flags & ParameterPieces::hiddenretparm) != 0) continue;
      ScopeLocal *local = fd->getScopeLocal();
      local->clearTypeRecommendations();
      local->addTypeRecommendation(res[i].addr, it->second.type);
      break;
    }
  } catch (...) {
  }
}

char *see_arch_model_names(see_arch *h) {
  try {
    std::string out = h->arch->defaultfp ? h->arch->defaultfp->getName() + "\n" : "";
    for (auto &kv : h->arch->protoModels) {
      if (h->arch->defaultfp && kv.second == h->arch->defaultfp) continue;
      out += kv.first;
      out += '\n';
    }
    return dupString(out);
  } catch (...) {
    return dupString("");
  }
}

int see_arch_collect_accesses(see_arch *h, uint64_t func, const char *name, see_access **out,
                              int32_t *count, char **err) {
  if (!out || !count || !name) { setError(err, "bad arguments"); return -1; }
  *out = nullptr;
  *count = 0;
  Funcdata *fd = nullptr;
  int rc = seeGuard(err, [&] {
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    Symbol *sym = nullptr;
    std::vector<std::pair<Varnode *, int64_t>> work;
    std::set<Varnode *> roots;
    std::string nm(name);
    int4 ptrSize = h->arch->getDefaultDataSpace()->getAddrSize();
    if (nm.rfind("@global:", 0) == 0) {
      // A pointer reloaded from a global: every read of the global's storage and every LOAD
      // from its constant address.
      uint64_t g = std::strtoull(nm.c_str() + 8, nullptr, 0);
      AddrSpace *data = h->arch->getDefaultDataSpace();
      for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
        Varnode *vn = *it;
        if (vn->getSpace() == data && vn->getOffset() == g && vn->getSize() == ptrSize && !vn->isWritten() && roots.insert(vn).second)
          work.push_back({vn, 0});
      }
      for (auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it) {
        PcodeOp *op = *it;
        if (op->code() != CPUI_LOAD || !op->getOut() || op->getOut()->getSize() != ptrSize) continue;
        Varnode *addr = op->getIn(1);
        bool hit = addr->isConstant() && addr->getOffset() == g;
        if (!hit && addr->isWritten() && addr->getDef()->code() == CPUI_PTRSUB && addr->getDef()->getIn(1)->isConstant()
            && addr->getDef()->getIn(0)->isSpacebase())
          hit = addr->getDef()->getIn(1)->getOffset() == g;
        if (hit && roots.insert(op->getOut()).second) work.push_back({op->getOut(), 0});
      }
    } else if (nm.rfind("@callarg:", 0) == 0) {
      // The value passed as argument N (0-based) at the call instruction SITE.
      char *rest = nullptr;
      uint64_t site = std::strtoull(nm.c_str() + 9, &rest, 0);
      int4 index = (rest && *rest == ':') ? (int4)std::strtol(rest + 1, nullptr, 0) : 0;
      for (int4 i = 0; i < fd->numCalls(); ++i) {
        PcodeOp *call = fd->getCallSpecs(i)->getOp();
        if (!call || call->getAddr().getOffset() != site) continue;
        if (index + 1 >= call->numInput()) {
          // No explicit argument (callee prototype unknown): the register the calling convention
          // passes argument N in, when it still holds the caller's own input at the call.
          ProtoModel *model = h->arch->getModel(fd->getFuncProto().getModelName());
          if (!model) model = h->arch->defaultfp;
          if (!model) continue;
          PrototypePieces pieces;
          pieces.model = model;
          pieces.firstVarArgSlot = -1;
          pieces.outtype = h->arch->types->getTypeVoid();
          Datatype *ptr = h->arch->types->getTypePointer(ptrSize, h->arch->types->getBase(1, TYPE_UNKNOWN), 1);
          for (int4 k = 0; k <= index; ++k) pieces.intypes.push_back(ptr);
          std::vector<ParameterPieces> res;
          model->assignParameterStorage(pieces, res, true);
          int4 seen = -1;
          Address slot;
          for (size_t k = 1; k < res.size(); ++k) {
            if ((res[k].flags & ParameterPieces::hiddenretparm) != 0) continue;
            if (++seen == index) { slot = res[k].addr; break; }
          }
          if (slot.isInvalid()) continue;
          Varnode *in = fd->findVarnodeInput(ptrSize, slot);
          if (!in) continue;
          bool clobbered = false;
          for (auto it = fd->beginOpAlive(); it != fd->endOpAlive() && !clobbered; ++it) {
            PcodeOp *op = *it;
            Varnode *o = op->getOut();
            if (!o || o->getSpace() != in->getSpace() || !(op->getAddr() < call->getAddr())) continue;
            if (o->overlap(in->getAddr(), in->getSize()) != -1 || in->overlap(o->getAddr(), o->getSize()) != -1) clobbered = true;
          }
          if (clobbered) continue;
          HighVariable *hv = seeHigh(in);
          if (hv && hv->getSymbol()) sym = hv->getSymbol();
          if (roots.insert(in).second) work.push_back({in, 0});
          continue;
        }
        Varnode *arg = call->getIn(index + 1);
        if (roots.insert(arg).second) work.push_back({arg, 0});
        // The rest of the argument's variable, when it is a named one.
        HighVariable *hv = seeHigh(arg);
        if (hv && hv->getSymbol()) sym = hv->getSymbol();
      }
      if (roots.empty()) throw LowlevelError("no call with that argument at the given address");
    } else if (name[0] == '@') {
      // The parameter passed in a register: the high of that register's input varnode.
      const VarnodeData &reg = h->arch->translate->getRegister(name + 1);
      Varnode *in = fd->findVarnodeInput(reg.size, reg.getAddr());
      HighVariable *hv = seeHigh(in);
      sym = hv ? hv->getSymbol() : nullptr;
      if (!sym) throw LowlevelError(std::string("no variable named '") + name + "' in " + fd->getName());
    } else {
      sym = seeFindLocal(fd, name);
      if (!sym) {
        std::ostringstream s;
        s << "no variable named '" << name << "' in " << fd->getName();
        throw LowlevelError(s.str());
      }
    }
    // Roots: every varnode belonging to the variable's high.
    if (sym) {
      for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
        Varnode *vn = *it;
        HighVariable *high = seeHigh(vn);
        if (high && high->getSymbol() == sym && roots.insert(vn).second) work.push_back({vn, 0});
      }
    }
    std::vector<see_access> acc;
    std::set<std::pair<Varnode *, int64_t>> seen;
    auto record = [&](int64_t off, int32_t size, uint32_t flags, PcodeOp *op, uint64_t callee = UINT64_MAX, int32_t arg = -1) {
      see_access a{};
      a.offset = off;
      a.size = size;
      a.flags = flags;
      a.address = op->getAddr().getOffset();
      a.callee = callee;
      a.arg_index = arg;
      acc.push_back(a);
    };
    while (!work.empty() && acc.size() < 4096) {
      auto [vn, off] = work.back();
      work.pop_back();
      if (!seen.insert({vn, off}).second || seen.size() > 20000) continue;
      for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
        PcodeOp *op = *it;
        Varnode *o = op->getOut();
        switch (op->code()) {
          case CPUI_COPY:
          case CPUI_CAST:
          case CPUI_MULTIEQUAL:
          case CPUI_INDIRECT:
            if (o && op->code() == CPUI_COPY && o->getSpace() == h->arch->getDefaultDataSpace() && o->getSize() == ptrSize) {
              // Stored in a global: other functions reload it from there.
              record(off, 0, SEE_ACCESS_ESCAPE, op, o->getOffset());
            }
            if (o) work.push_back({o, off});
            break;
          case CPUI_INT_ADD:
          case CPUI_PTRSUB: {
            Varnode *other = op->getIn(0) == vn ? op->getIn(1) : op->getIn(0);
            if (o && other->isConstant()) work.push_back({o, off + seeSignedConst(other)});
            break;
          }
          case CPUI_INT_SUB:
            if (o && op->getIn(0) == vn && op->getIn(1)->isConstant()) work.push_back({o, off - seeSignedConst(op->getIn(1))});
            break;
          case CPUI_PTRADD:
            if (o && op->getIn(0) == vn) {
              int64_t elem = (int64_t)op->getIn(2)->getOffset();
              if (op->getIn(1)->isConstant()) {
                work.push_back({o, off + seeSignedConst(op->getIn(1)) * elem});
              } else {
                record(off, (int32_t)elem, SEE_ACCESS_ARRAY, op);
              }
            }
            break;
          case CPUI_LOAD:
            if (op->getIn(1) == vn && o) {
              HighVariable *hv = seeHigh(o);
              record(off, o->getSize(), SEE_ACCESS_LOAD | seeUseFlags(o) | seeTypeFlags(hv ? hv->getType() : o->getType()), op);
            }
            break;
          case CPUI_STORE:
            if (op->getIn(2) == vn && vn->getSize() == ptrSize) {
              Varnode *addr = op->getIn(1);
              uint64_t g = UINT64_MAX;
              if (addr->isConstant()) g = addr->getOffset();
              else if (addr->isWritten() && addr->getDef()->code() == CPUI_PTRSUB && addr->getDef()->getIn(0)->isSpacebase()
                       && addr->getDef()->getIn(1)->isConstant()) g = addr->getDef()->getIn(1)->getOffset();
              if (g != UINT64_MAX) record(off, 0, SEE_ACCESS_ESCAPE, op, g);
            }
            if (op->getIn(1) == vn) {
              Varnode *val = op->getIn(2);
              HighVariable *hv = seeHigh(val);
              record(off, val->getSize(), SEE_ACCESS_STORE | seeDefFlags(val) | seeTypeFlags(hv ? hv->getType() : val->getType()), op);
            }
            break;
          case CPUI_CALL:
          case CPUI_CALLIND:
            for (int4 i = 1; i < op->numInput(); ++i) {
              if (op->getIn(i) != vn) continue;
              uint64_t callee = UINT64_MAX;
              FuncCallSpecs *fc = fd->getCallSpecs(op);  // input 0 is an fspec reference by now
              if (fc && !fc->getEntryAddress().isInvalid()) callee = fc->getEntryAddress().getOffset();
              else if (op->code() == CPUI_CALL && op->getIn(0)->getSpace()->getType() == IPTR_PROCESSOR) callee = op->getIn(0)->getOffset();
              record(off, 0, SEE_ACCESS_CALL, op, callee, i - 1);
            }
            break;
          default:
            break;
        }
      }
    }
    // Calls whose arguments the decompiler could not see (callee prototype unknown): a register
    // parameter still holding the variable at the call is an implicit argument in its slot.
    ProtoModel *model = h->arch->getModel(fd->getFuncProto().getModelName());
    if (!model) model = h->arch->defaultfp;
    for (Varnode *root : roots) {
      if (!root->isInput() || root->getSpace()->getType() != IPTR_PROCESSOR) continue;
      int4 slot = 0, slotsize = 0;
      if (!model || !model->possibleInputParamWithSlot(root->getAddr(), root->getSize(), slot, slotsize)) continue;
      for (int4 i = 0; i < fd->numCalls(); ++i) {
        FuncCallSpecs *fc = fd->getCallSpecs(i);
        PcodeOp *call = fc->getOp();
        if (!call || fc->isInputLocked()) continue;
        bool explicitArg = false;
        for (int4 k = 1; k < call->numInput(); ++k)
          if (roots.count(call->getIn(k))) explicitArg = true;
        if (explicitArg) continue;
        bool clobbered = false;
        for (auto it = fd->beginOpAlive(); it != fd->endOpAlive() && !clobbered; ++it) {
          PcodeOp *op = *it;
          Varnode *o = op->getOut();
          if (!o || o->getSpace() != root->getSpace() || !(op->getAddr() < call->getAddr())) continue;
          if (o->overlap(root->getAddr(), root->getSize()) != -1 || root->overlap(o->getAddr(), o->getSize()) != -1) clobbered = true;
        }
        if (clobbered) continue;
        uint64_t callee = fc->getEntryAddress().isInvalid() ? UINT64_MAX : fc->getEntryAddress().getOffset();
        record(0, 0, SEE_ACCESS_CALL, call, callee, -1);
        std::string rn = h->arch->translate->getRegisterName(root->getSpace(), root->getOffset(), root->getSize());
        std::strncpy(acc.back().reg, rn.c_str(), sizeof(acc.back().reg) - 1);
      }
    }
    *count = (int32_t)acc.size();
    *out = static_cast<see_access *>(std::malloc(sizeof(see_access) * std::max<size_t>(1, acc.size())));
    if (!acc.empty()) std::memcpy(*out, acc.data(), sizeof(see_access) * acc.size());
    h->arch->clearAnalysis(fd);
    fd = nullptr;
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc;
}

} // extern "C"

// MARK: Decompiler controls (appended)
//
// Split and merge variables become user local symbols (name- and size-locked, so they survive
// clearAnalysis): a split is one isolated symbol per definition web, a merge is one symbol
// with an entry per merged variable (Merge::mergeMultiEntry then joins them). Union field
// choices are UnionFacetSymbols. Call-site prototypes go into the function's Override table,
// function flags onto its FuncProto. see_arch_reset_overrides undoes all of it.

namespace {

/// Access to protected/private engine members without patching the vendored sources (the
/// explicit-instantiation access rule: [temp.explicit]/12).
template <typename Tag, typename Tag::type M> struct SeeRob {
  friend typename Tag::type seeGet(Tag) { return M; }
};
struct SeeOverrideClear { typedef void (Override::*type)(void); friend type seeGet(SeeOverrideClear); };
template struct SeeRob<SeeOverrideClear, &Override::clear>;
struct SeeAddDynamicMap { typedef void (Scope::*type)(Symbol *, DynamicEntry *); friend type seeGet(SeeAddDynamicMap); };
template struct SeeRob<SeeAddDynamicMap, &Scope::addDynamicMapInternal>;

struct SeeOverrideState {
  SeeArchitecture *arch = nullptr;
  std::map<uint64_t, std::set<std::string>> symbols;  // function → local symbol names we added
  std::set<uint64_t> overridden;                      // functions whose Override table we wrote
  std::set<uint64_t> flagged;                         // functions given flags
};

std::mutex gOverrideMutex;
std::unordered_map<see_arch *, SeeOverrideState> gOverrides;

SeeOverrideState &overrideState(see_arch *h) {
  std::lock_guard<std::mutex> lock(gOverrideMutex);
  SeeOverrideState &s = gOverrides[h];
  if (s.arch != h->arch) {
    s = SeeOverrideState();
    s.arch = h->arch;
  }
  return s;
}

Funcdata *seeFunction(see_arch *h, uint64_t addr) {
  Address a(h->arch->getDefaultCodeSpace(), addr);
  Scope *scope = h->arch->symboltab->getGlobalScope();
  Funcdata *fd = scope->findFunction(a);
  if (!fd) {
    std::ostringstream nm;
    nm << "FUN_" << std::hex << addr;
    fd = scope->addFunction(a, nm.str())->getFunction();
  }
  return fd;
}

std::string seeJSON(const std::string &s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          o += buf;
        } else {
          o += (char)c;
        }
    }
  }
  return o + "\"";
}

std::string seeHex(uint64_t v) {
  std::ostringstream s;
  s << "\"0x" << std::hex << v << "\"";
  return s.str();
}

HighVariable *seeFindHighByName(Funcdata *fd, const char *name) {
  for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
    HighVariable *hv = seeHigh(*it);
    if (!hv) continue;
    Symbol *s = hv->getSymbol();
    if (s && s->getName() == name) return hv;
  }
  return nullptr;
}

/// DynamicHash::uniqueHash(op, slot, fd) as Ghidra's Java side computes it. The vendored C++
/// version empties its candidate list before scanning it and so always yields 0 (nothing in
/// the C++ decompiler calls it; the GUI uses the Java one), and it kept the last method's hash
/// instead of the winning one. findOp reads hashes made here.
void seeUniqueOpHash(const PcodeOp *op, int4 slot, Funcdata *fd, uint8 &outHash, Address &outAddr) {
  outHash = 0;
  outAddr = Address();
  while (DynamicHash::transtable[op->code()] == 0) {  // step off ops the hash ignores
    if (slot >= 0) {
      const Varnode *vn = op->getOut();
      if (!vn) return;
      op = vn->loneDescend();
      if (!op) return;
      slot = op->getSlot(vn);
    } else {
      const Varnode *vn = op->getIn(0);
      if (!vn || !vn->isWritten()) return;
      op = vn->getDef();
    }
  }
  std::vector<PcodeOp *> oplist;
  DynamicHash::gatherOpsAtAddress(oplist, fd, op->getAddr());
  const size_t maxDuplicates = 8;
  std::vector<PcodeOp *> champion;
  uint8 champHash = 0;
  Address champAddr;
  for (uint4 method = 4; method < 7; ++method) {
    DynamicHash dh;
    dh.calcHash(op, slot, method);
    if (dh.getHash() == 0) return;
    std::vector<PcodeOp *> same;
    for (PcodeOp *other : oplist) {
      if (slot >= other->numInput()) continue;
      DynamicHash d2;
      d2.calcHash(other, slot, method);
      if (DynamicHash::getComparable(d2.getHash()) == DynamicHash::getComparable(dh.getHash())) {
        same.push_back(other);
        if (same.size() > maxDuplicates) break;
      }
    }
    if (same.size() <= maxDuplicates && (champion.empty() || same.size() < champion.size())) {
      champion = same;
      champHash = dh.getHash();
      champAddr = dh.getAddress();
      if (champion.size() == 1) break;
    }
  }
  if (champion.empty()) return;
  uint8 total = champion.size() - 1;
  uint8 pos = 0;
  while (pos <= total && champion[pos] != op) ++pos;
  if (pos > total) return;
  outHash = champHash | (pos << 49) | (total << 52);
  outAddr = champAddr;
}

/// The union a varnode's type refers to (directly, through a pointer, or as a partial union).
TypeUnion *seeUnionOf(Datatype *dt) {
  if (!dt) return nullptr;
  if (dt->getMetatype() == TYPE_PTR) dt = static_cast<TypePointer *>(dt)->getPtrTo();
  if (dt->getMetatype() == TYPE_PARTIALUNION) return static_cast<TypePartialUnion *>(dt)->getParentUnion();
  if (dt->getMetatype() == TYPE_UNION) return static_cast<TypeUnion *>(dt);
  return nullptr;
}

} // namespace

extern "C" {

char *see_arch_variable_info(see_arch *h, uint64_t func, const char *name, char **err) {
  if (!name) { setError(err, "missing name"); return nullptr; }
  Funcdata *fd = nullptr;
  std::string out;
  int rc = seeGuard(err, [&] {
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    HighVariable *high = seeFindHighByName(fd, name);
    if (!high) {
      std::ostringstream s;
      s << "no variable named '" << name << "' in " << fd->getName();
      throw LowlevelError(s.str());
    }
    Symbol *sym = high->getSymbol();
    int4 n = high->numInstances();
    // Definition webs: instances joined through MULTIEQUAL / INDIRECT must stay one variable.
    std::vector<int4> parent(n);
    std::map<const Varnode *, int4> index;
    for (int4 i = 0; i < n; ++i) { parent[i] = i; index[high->getInstance(i)] = i; }
    std::function<int4(int4)> find = [&](int4 x) { return parent[x] == x ? x : (parent[x] = find(parent[x])); };
    for (int4 i = 0; i < n; ++i) {
      Varnode *vn = high->getInstance(i);
      if (!vn->isWritten()) continue;
      PcodeOp *def = vn->getDef();
      if (def->code() != CPUI_MULTIEQUAL && def->code() != CPUI_INDIRECT) continue;
      for (int4 k = 0; k < def->numInput(); ++k) {
        auto it = index.find(def->getIn(k));
        if (it != index.end()) parent[find(it->second)] = find(i);
      }
    }
    std::map<int4, int4> groupIds;  // root → group number, in instance order
    std::ostringstream s;
    Datatype *type = high->getType();
    s << "{\"name\":" << seeJSON(name) << ",\"type\":" << seeJSON(type ? type->getName() : "")
      << ",\"size\":" << (type ? type->getSize() : high->getInstance(0)->getSize());
    if (sym) {
      s << ",\"category\":" << sym->getCategory() << ",\"entries\":[";
      for (int4 i = 0; i < sym->numEntries(); ++i) {
        SymbolEntry *e = sym->getMapEntry(i);
        if (i) s << ',';
        s << "{\"dynamic\":" << (e->isDynamic() ? "true" : "false") << ",\"size\":" << e->getSize();
        Address use = e->getFirstUseAddress();
        s << ",\"pc\":" << seeHex(use.isInvalid() ? 0 : use.getOffset());
        if (e->isDynamic()) {
          s << ",\"hash\":" << seeHex(static_cast<DynamicEntry *>(e)->getHash());
        } else {
          const Address &a = static_cast<MapEntry *>(e)->getAddr();
          s << ",\"space\":" << seeJSON(a.getSpace()->getName()) << ",\"offset\":" << seeHex(a.getOffset());
        }
        s << '}';
      }
      s << ']';
    }
    s << ",\"instances\":[";
    bool first = true;
    for (int4 i = 0; i < n; ++i) {
      Varnode *vn = high->getInstance(i);
      if (vn->isAnnotation() || vn->isConstant()) continue;
      int4 root = find(i);
      if (!groupIds.count(root)) { int4 g = (int4)groupIds.size(); groupIds[root] = g; }
      DynamicHash dh;
      dh.uniqueHash(vn, fd);
      uint64_t pc = vn->isWritten() ? vn->getDef()->getAddr().getOffset() : func;
      if (!first) s << ',';
      first = false;
      s << "{\"group\":" << groupIds[root] << ",\"pc\":" << seeHex(pc) << ",\"use\":"
        << seeHex(dh.getAddress().isInvalid() ? 0 : dh.getAddress().getOffset()) << ",\"hash\":" << seeHex(dh.getHash())
        << ",\"size\":" << vn->getSize() << ",\"space\":" << seeJSON(vn->getSpace()->getName())
        << ",\"offset\":" << seeHex(vn->getOffset()) << ",\"written\":" << (vn->isWritten() ? "true" : "false")
        << ",\"input\":" << (vn->isInput() ? "true" : "false") << ",\"addr_tied\":" << (vn->isAddrTied() ? "true" : "false")
        << ",\"phi\":"
        << ((vn->isWritten() && (vn->getDef()->code() == CPUI_MULTIEQUAL || vn->getDef()->code() == CPUI_INDIRECT)) ? "true" : "false")
        << '}';
    }
    s << "]}";
    out = s.str();
    h->arch->clearAnalysis(fd);
    fd = nullptr;
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc == 0 ? dupString(out) : nullptr;
}

char *see_arch_find_variable(see_arch *h, uint64_t func, const char *space, uint64_t offset, int32_t size,
                             uint64_t hash, char **err) {
  Funcdata *fd = nullptr;
  std::string found;
  int rc = seeGuard(err, [&] {
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    for (auto it = fd->beginLoc(); it != fd->endLoc() && found.empty(); ++it) {
      HighVariable *hv = seeHigh(*it);
      Symbol *sym = hv ? hv->getSymbol() : nullptr;
      if (!sym) continue;
      for (int4 i = 0; i < sym->numEntries() && found.empty(); ++i) {
        SymbolEntry *e = sym->getMapEntry(i);
        if (e->isDynamic()) {
          if (!space && static_cast<DynamicEntry *>(e)->getHash() == hash) found = sym->getName();
        } else if (space) {
          const Address &a = static_cast<MapEntry *>(e)->getAddr();
          if (a.getSpace()->getName() == space && a.getOffset() == offset && (size <= 0 || e->getSize() == size)) found = sym->getName();
        }
      }
    }
    h->arch->clearAnalysis(fd);
    fd = nullptr;
    if (found.empty()) throw LowlevelError("no variable at that storage");
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc == 0 ? dupString(found) : nullptr;
}

int see_arch_add_local_symbol(see_arch *h, uint64_t func, const char *name, const see_symentry *entries,
                              int32_t count, int isolate, char **err) {
  if (!name || !*name || !entries || count < 1) { setError(err, "bad arguments"); return -1; }
  return seeGuard(err, [&] {
    Funcdata *fd = seeFunction(h, func);
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    Scope *scope = fd->getScopeLocal();
    AddrSpace *code = h->arch->getDefaultCodeSpace();
    int4 size = entries[0].size;
    if (size <= 0) throw LowlevelError("bad variable size");
    Datatype *ct = h->arch->types->getBase(size, TYPE_UNKNOWN);
    // A symbol of ours with this name from an earlier push is replaced.
    std::vector<Symbol *> existing;
    scope->findByName(name, existing);
    for (Symbol *e : existing) scope->removeSymbol(e);
    Symbol *sym = nullptr;
    for (int32_t i = 0; i < count; ++i) {
      const see_symentry &e = entries[i];
      if (e.size != size) throw LowlevelError("merged variables must have the same size");
      if (e.kind == SEE_SYMENTRY_DYNAMIC) {
        Address use(code, e.pc);
        if (!sym) {
          sym = scope->addDynamicSymbol(name, ct, use, e.hash);
        } else {
          RangeList rl;
          rl.insertRange(code, e.pc, e.pc);
          DynamicEntry *de = new DynamicEntry(sym, Varnode::mapped, e.hash, 0, size, rl);
          (scope->*seeGet(SeeAddDynamicMap()))(sym, de);
        }
      } else {
        AddrSpace *spc = e.space ? h->arch->getSpaceByName(e.space) : nullptr;
        if (!spc) throw LowlevelError(std::string("unknown address space ") + (e.space ? e.space : "(null)"));
        Address a(spc, e.offset);
        Address use = e.pc ? Address(code, e.pc) : Address();
        if (!sym) sym = scope->addSymbol(name, ct, a, use)->getSymbol();
        else scope->addMapPoint(sym, a, use);
      }
    }
    scope->setAttribute(sym, Varnode::typelock | Varnode::namelock);
    if (isolate) sym->setIsolated(true);
    overrideState(h).symbols[func].insert(name);
    return 0;
  });
}

char *see_arch_union_accesses(see_arch *h, uint64_t func, uint64_t pc, char **err) {
  Funcdata *fd = nullptr;
  std::string out;
  int rc = seeGuard(err, [&] {
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    Address a(h->arch->getDefaultCodeSpace(), pc);
    std::ostringstream s;
    s << '[';
    std::set<uint64_t> seen;
    bool first = true;
    for (auto it = fd->beginOp(a); it != fd->endOp(a); ++it) {
      PcodeOp *op = it->second;
      if (op->isDead()) continue;
      for (int4 slot = -1; slot < op->numInput(); ++slot) {
        Varnode *vn = slot < 0 ? op->getOut() : op->getIn(slot);
        if (!vn) continue;
        Datatype *facing = nullptr;
        if (seeHigh(vn)) facing = slot < 0 ? vn->getHighTypeDefFacing() : vn->getHighTypeReadFacing(op);
        if (!facing) facing = vn->getType();
        TypeUnion *u = seeUnionOf(facing);
        if (!u && seeHigh(vn)) u = seeUnionOf(vn->getHigh()->getType());
        if (!u) continue;
        uint8 hash = 0;
        Address use;
        seeUniqueOpHash(op, slot, fd, hash, use);
        if (hash == 0 || !seen.insert(hash).second) continue;
        const ResolvedUnion *res = fd->getUnionField(facing, op, slot);
        if (!first) s << ',';
        first = false;
        s << "{\"slot\":" << slot << ",\"op\":" << seeJSON(op->getOpcode()->getName()) << ",\"hash\":" << seeHex(hash)
          << ",\"use\":" << seeHex(use.isInvalid() ? pc : use.getOffset())
          << ",\"union\":" << seeJSON(u->getName()) << ",\"field\":" << (res ? res->getFieldNum() : -1) << ",\"fields\":[";
        for (int4 f = 0; f < u->numDepend(); ++f) {
          if (f) s << ',';
          s << seeJSON(u->getField(f)->name);
        }
        s << "]}";
      }
    }
    s << ']';
    out = s.str();
    h->arch->clearAnalysis(fd);
    fd = nullptr;
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc == 0 ? dupString(out) : nullptr;
}

int see_arch_set_union_facet(see_arch *h, uint64_t func, see_dtype *type, int32_t field, uint64_t use,
                             uint64_t hash, char **err) {
  if (!type) { setError(err, "missing union type"); return -1; }
  return seeGuard(err, [&] {
    Datatype *dt = reinterpret_cast<Datatype *>(type);
    if (dt->getMetatype() != TYPE_UNION) throw LowlevelError(dt->getName() + " is not a union");
    if (field < -1 || field >= dt->numDepend()) throw LowlevelError("union field index out of range");
    Funcdata *fd = seeFunction(h, func);
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    Scope *scope = fd->getScopeLocal();
    std::ostringstream nm;
    nm << "unionfacet_" << std::hex << hash;
    std::vector<Symbol *> existing;
    scope->findByName(nm.str(), existing);
    for (Symbol *e : existing) scope->removeSymbol(e);
    Symbol *sym = scope->addUnionFacetSymbol(nm.str(), dt, field, Address(h->arch->getDefaultCodeSpace(), use), hash);
    scope->setAttribute(sym, Varnode::typelock | Varnode::namelock);
    overrideState(h).symbols[func].insert(nm.str());
    return 0;
  });
}

int see_arch_set_call_override(see_arch *h, uint64_t func, uint64_t callsite, const char *model, int has_proto,
                               see_dtype *ret, see_dtype *const *params, const char *const *names, int32_t count,
                               int variadic, int noreturn, char **err) {
  return seeGuard(err, [&] {
    Funcdata *fd = seeFunction(h, func);
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    ProtoModel *m = (model && *model) ? h->arch->getModel(model) : nullptr;
    if (model && *model && !m) throw LowlevelError(std::string("unknown calling convention: ") + model);
    if (!m) m = h->arch->defaultfp;
    FuncProto *fp = new FuncProto();
    fp->setInternal(m, h->arch->types->getTypeVoid());
    if (has_proto) {
      PrototypePieces p;
      p.model = m;
      p.name = "";
      p.outtype = ret ? reinterpret_cast<Datatype *>(ret) : h->arch->types->getTypeVoid();
      for (int32_t i = 0; i < count; ++i) {
        if (!params[i]) { delete fp; throw LowlevelError("missing parameter type"); }
        p.intypes.push_back(reinterpret_cast<Datatype *>(params[i]));
        p.innames.push_back(names && names[i] ? names[i] : "");
      }
      p.firstVarArgSlot = variadic ? count : -1;
      fp->updateAllTypes(p);
      fp->setInputLock(true);
      fp->setOutputLock(true);
    }
    fp->setModelLock(true);
    fp->setNoReturn(noreturn != 0);
    fd->getOverride().insertProtoOverride(Address(h->arch->getDefaultCodeSpace(), callsite), fp);
    overrideState(h).overridden.insert(func);
    return 0;
  });
}

int see_arch_set_function_flags(see_arch *h, uint64_t func, const char *model, int32_t noreturn, int32_t inline_,
                                char **err) {
  return seeGuard(err, [&] {
    Funcdata *fd = seeFunction(h, func);
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    FuncProto &proto = fd->getFuncProto();
    if (model && *model) {
      ProtoModel *m = h->arch->getModel(model);
      if (!m) throw LowlevelError(std::string("unknown calling convention: ") + model);
      bool nr = proto.isNoReturn();
      if (proto.getModelName() != m->getName()) proto.setModel(m);
      proto.setModelLock(true);
      proto.setNoReturn(nr);
    }
    if (noreturn >= 0) proto.setNoReturn(noreturn != 0);
    if (inline_ >= 0) proto.setInline(inline_ != 0);
    overrideState(h).flagged.insert(func);
    return 0;
  });
}

void see_arch_reset_overrides(see_arch *h) {
  SeeOverrideState &st = overrideState(h);
  Scope *g = globalScope(h);
  AddrSpace *code = h->arch->getDefaultCodeSpace();
  for (auto &kv : st.symbols) {
    try {
      Funcdata *fd = g->findFunction(Address(code, kv.first));
      if (!fd) continue;
      if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
      for (const std::string &nm : kv.second) {
        std::vector<Symbol *> res;
        fd->getScopeLocal()->findByName(nm, res);
        for (Symbol *s : res) fd->getScopeLocal()->removeSymbol(s);
      }
    } catch (...) {
    }
  }
  for (uint64_t f : st.overridden) {
    try {
      Funcdata *fd = g->findFunction(Address(code, f));
      if (!fd) continue;
      if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
      // Also drops tail-call flow overrides; GhidraBackend re-marks those before every run.
      (fd->getOverride().*seeGet(SeeOverrideClear()))();
    } catch (...) {
    }
  }
  for (uint64_t f : st.flagged) {
    try {
      Funcdata *fd = g->findFunction(Address(code, f));
      if (!fd) continue;
      if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
      FuncProto &proto = fd->getFuncProto();
      proto.setInline(false);
      proto.setNoReturn(false);
      proto.setModelLock(false);
      if (!proto.isInputLocked() && proto.getModelName() != h->arch->defaultfp->getName()) proto.setModel(h->arch->defaultfp);
    } catch (...) {
    }
  }
  st.symbols.clear();
  st.overridden.clear();
  st.flagged.clear();
}

} // extern "C"

// MARK: Stack frames (docs/stack-frames.md; SeeTypes.StackFrames drives these)

extern "C" {

int see_arch_add_stack_symbol(see_arch *h, uint64_t func, const char *name, int64_t offset, see_dtype *type, char **err) {
  if (!name || !*name || !type) { setError(err, "bad arguments"); return -1; }
  return seeGuard(err, [&] {
    Funcdata *fd = seeFunction(h, func);
    if (fd->isProcStarted()) h->arch->clearAnalysis(fd);
    AddrSpace *spc = h->arch->getStackSpace();
    if (!spc) throw LowlevelError("this processor has no stack space");
    Datatype *ct = reinterpret_cast<Datatype *>(type);
    if (ct->getSize() <= 0) throw LowlevelError("stack variable type has no size");
    Scope *scope = fd->getScopeLocal();
    std::vector<Symbol *> existing;
    scope->findByName(name, existing);
    for (Symbol *e : existing) scope->removeSymbol(e);
    Address a(spc, spc->wrapOffset(static_cast<uintb>(offset)));
    Symbol *sym = scope->addSymbol(name, ct, a, Address())->getSymbol();
    scope->setAttribute(sym, Varnode::typelock | Varnode::namelock);
    overrideState(h).symbols[func].insert(name);
    return 0;
  });
}

char *see_arch_stack_variables(see_arch *h, uint64_t func, char **err) {
  Funcdata *fd = nullptr;
  std::string out;
  int rc = seeGuard(err, [&] {
    fd = seeAnalyze(h, func, err);
    if (!fd) return -1;
    AddrSpace *spc = h->arch->getStackSpace();
    std::ostringstream s;
    s << '[';
    bool first = true;
    ScopeLocal *scope = fd->getScopeLocal();
    if (spc) {
      int4 bits = spc->getAddrSize() * 8;
      for (MapIterator it = scope->begin(); it != scope->end(); ++it) {
        const MapEntry *e = *it;
        if (!e || e->getAddr().getSpace() != spc) continue;
        Symbol *sym = e->getSymbol();
        uintb off = e->getAddr().getOffset();
        int64_t so;
        if (bits >= 64) so = static_cast<int64_t>(off);
        else {
          uintb sign = static_cast<uintb>(1) << (bits - 1);
          uintb maskv = (static_cast<uintb>(1) << bits) - 1;
          off &= maskv;
          so = static_cast<int64_t>((off & sign) ? (off | ~maskv) : off);
        }
        Datatype *t = sym->getType();
        std::string tname = t ? t->getName() : "";
        if (t && tname.empty()) {
          std::ostringstream ts;
          t->printRaw(ts);
          tname = ts.str();
        }
        if (!first) s << ',';
        first = false;
        s << "{\"name\":" << seeJSON(sym->getName()) << ",\"offset\":" << so << ",\"size\":" << e->getSize()
          << ",\"type\":" << seeJSON(tname) << ",\"category\":" << sym->getCategory()
          << ",\"locked\":" << (sym->isNameLocked() ? "true" : "false") << '}';
      }
    }
    s << ']';
    out = s.str();
    h->arch->clearAnalysis(fd);
    fd = nullptr;
    return 0;
  });
  if (fd) { try { h->arch->clearAnalysis(fd); } catch (...) {} }
  return rc == 0 ? dupString(out) : nullptr;
}

} // extern "C"

// MARK: Assembler support (see_assemble.h)

#include "see_assemble.h"

namespace {
// Standard-conforming access to private members through explicit instantiation.
template <typename Tag, typename Tag::type M> struct SeeAsmRob {
  friend typename Tag::type seeAsmGet(Tag) { return M; }
};
struct SeeTagDiscache { typedef DisassemblyCache *Sleigh::*type; friend type seeAsmGet(SeeTagDiscache); };
struct SeeTagTree { typedef DecisionNode *SubtableSymbol::*type; friend type seeAsmGet(SeeTagTree); };
struct SeeTagList { typedef vector<pair<DisjointPattern *, Constructor *>> DecisionNode::*type; friend type seeAsmGet(SeeTagList); };
struct SeeTagChildren { typedef vector<DecisionNode *> DecisionNode::*type; friend type seeAsmGet(SeeTagChildren); };
struct SeeTagPieces { typedef vector<string> Constructor::*type; friend type seeAsmGet(SeeTagPieces); };
struct SeeTagWhite { typedef int4 Constructor::*type; friend type seeAsmGet(SeeTagWhite); };
struct SeeTagFlow { typedef int4 Constructor::*type; friend type seeAsmGet(SeeTagFlow); };
template struct SeeAsmRob<SeeTagDiscache, &Sleigh::discache>;
template struct SeeAsmRob<SeeTagTree, &SubtableSymbol::decisiontree>;
template struct SeeAsmRob<SeeTagList, &DecisionNode::list>;
template struct SeeAsmRob<SeeTagChildren, &DecisionNode::children>;
template struct SeeAsmRob<SeeTagPieces, &Constructor::printpiece>;
template struct SeeAsmRob<SeeTagWhite, &Constructor::firstwhitespace>;
template struct SeeAsmRob<SeeTagFlow, &Constructor::flowthruindex>;

void seeCollectPatterns(DecisionNode *node, std::vector<std::pair<DisjointPattern *, Constructor *>> &out) {
  if (!node) return;
  for (auto &p : node->*seeAsmGet(SeeTagList())) out.push_back(p);
  for (DecisionNode *c : node->*seeAsmGet(SeeTagChildren())) seeCollectPatterns(c, out);
}
} // namespace

extern "C" {

int see_asm_patterns(see_arch *h, see_asm_pattern *out, int cap) {
  Sleigh *sl = dynamic_cast<Sleigh *>(const_cast<Translate *>(h->arch->translate));
  if (!sl) return 0;
  SubtableSymbol *root = dynamic_cast<SubtableSymbol *>(sl->findSymbol("instruction"));
  if (!root) return 0;
  std::vector<std::pair<DisjointPattern *, Constructor *>> pairs;
  seeCollectPatterns(root->*seeAsmGet(SeeTagTree()), pairs);
  std::set<std::string> seen;
  int n = 0;
  for (auto &pr : pairs) {
    DisjointPattern *pat = pr.first;
    Constructor *ct = pr.second;
    see_asm_pattern p;
    std::memset(&p, 0, sizeof(p));
    p.ctor = (uint32_t)ct->getId();
    p.length = std::min(16, std::max(0, pat->getLength(false)));
    for (int i = 0; i < p.length; ++i) {
      p.mask[i] = (uint8_t)pat->getMask(8 * i, 8, false);
      p.value[i] = (uint8_t)(pat->getValue(8 * i, 8, false) & p.mask[i]);
    }
    p.context_length = std::min(16, std::max(0, pat->getLength(true)));
    for (int i = 0; i < p.context_length; ++i) {
      p.cmask[i] = (uint8_t)pat->getMask(8 * i, 8, true);
      p.cvalue[i] = (uint8_t)(pat->getValue(8 * i, 8, true) & p.cmask[i]);
    }
    std::string m;
    if (ct->*seeAsmGet(SeeTagFlow()) == -1) {
      const vector<string> &pieces = ct->*seeAsmGet(SeeTagPieces());
      int4 fw = ct->*seeAsmGet(SeeTagWhite());
      int4 end = fw == -1 ? (int4)pieces.size() : fw;
      for (int4 i = 0; i < end; ++i) {
        if (!pieces[i].empty() && pieces[i][0] == '\n') m += '\x01';
        else m += pieces[i];
      }
    }
    std::strncpy(p.mnemonic, m.c_str(), sizeof(p.mnemonic) - 1);
    std::string key = std::to_string(p.ctor) + ":" + std::string((const char *)p.mask, p.length) + std::string((const char *)p.value, p.length) +
                      ":" + std::string((const char *)p.cmask, p.context_length) + std::string((const char *)p.cvalue, p.context_length);
    if (!seen.insert(key).second) continue;
    if (n < cap) out[n] = p;
    ++n;
  }
  return n;
}

int see_context_bytes(see_arch *h, uint64_t addr, uint8_t *out, int cap) {
  ContextDatabase *db = h->arch->context;
  if (!db) return 0;
  int4 words = db->getContextSize();
  const uintm *ctx = db->getContext(Address(h->arch->getDefaultCodeSpace(), addr));
  if (!ctx) return 0;
  int n = std::min(cap, (int)(words * sizeof(uintm)));
  for (int k = 0; k < n; ++k) out[k] = (uint8_t)((ctx[k / 4] >> (24 - 8 * (k % 4))) & 0xff);
  return n;
}

void see_decode_forget(see_arch *h, uint64_t addr) {
  Sleigh *sl = dynamic_cast<Sleigh *>(const_cast<Translate *>(h->arch->translate));
  if (!sl) return;
  DisassemblyCache *dc = sl->*seeAsmGet(SeeTagDiscache());
  if (!dc) return;
  Address a(h->arch->getDefaultCodeSpace(), addr);
  dc->getParserContext(a)->setParserState(ParserContext::uninitialized);
}

} // extern "C"
