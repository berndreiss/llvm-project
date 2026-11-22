//== PostgresChecker.cpp ------------------------------*- C++ -*--==//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This file defines PostgresChecker, a checker for memory management related 
// issues when using the PostgreSQL API. It includes checks for use-after-free
// and double-free.
//
// It divides PostgreSQL functions that handle memory into five categories:
//   
//   1. Strict functions: 
//       These functions will always free memory and, therefore, are treated
//       like traditional free functions.
//   2. Dependent functions: 
//       These functions will free memory depending on another parameter.
//       This could, for example, be a boolean 'shouldFree' being passed to the 
//       function, deciding whether another parameter is freed.
//   3. Arbitrary functions:
//       Like dependent functions, the freeing of the parameter is dependent on
//       certain circumstances, which, however, cannot be checked statically.
//   4. Reassigning functions: 
//       Functions like realloc.
//   5. Functions returnign boolean:
//       Functions that always return true or false when a parameter is freed.
//
// The first three categories partition the set of all memory manamgent related
// PostgreSQL functions. For these the checker implements logic similar to the 
// MallocChecker. Categories 4 and 5 are pattern based and only serve to provide 
// better feedback to the developer.
//
//===----------------------------------------------------------------------===//

#include "clang/StaticAnalyzer/Frontend/CheckerRegistry.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CallEvent.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CheckerContext.h"
#include <clang/Basic/LLVM.h>
#include <llvm/Support/raw_ostream.h>
#include <string>
#include <libpq-fe.h>

using namespace clang;
using namespace ento;

class PGRefState;
struct DependencyInfo;
enum Category {Strict, Dependent, Arbitrary};
enum Tristate {True, False, Undefined};

namespace{

class PostgresChecker :
    public Checker<check::PreCall, check::Location, check::PreStmt<ReturnStmt>> {
  mutable std::unique_ptr<BugType> BT_Free_Strict;
  mutable std::unique_ptr<BugType> BT_Free_Arbitrary;

public:
  void checkPreCall(const CallEvent &Call, CheckerContext &C) const;
  void checkLocation(SVal l, bool isLoad, const Stmt *S, 
                     CheckerContext &C) const;
  void checkPreStmt(const ReturnStmt *S, CheckerContext &C) const;
  bool checkUseAfterFree(SymbolRef Sym, std::string varName, 
                         CheckerContext &C, const Stmt * S) const;
private:
  void HandleFree(const CallEvent &Call, CheckerContext &C, 
                        Category Cat) const;
  void HandleUseAfterFree(CheckerContext &C, SourceRange Range, const 
                          PGRefState *RS, std::string varName, 
                          Category Cat) const;
  void HandleDoubleFree(CheckerContext &C, SourceRange Range, 
                        const PGRefState *RS, std::string varName, 
                        Category FirstFreeCat, Category Cat) const;
  void emitReport(const PGRefState *RS, BugType *BT, CheckerContext &C, 
                  std::string message) const;
};
} // end of anonymous namespace

// Map that tracks PGRefStates for symbol references. Entries are defined in the 
// state of the CheckContext and can be accessed on all successive paths.
REGISTER_MAP_WITH_PROGRAMSTATE(RegionStatePG, SymbolRef, PGRefState)

// Storing the state at the function call.
class PGRefState {
  // Keep track of whether the call was strict or arbitrary.
  enum Kind {
    // Reference to released/freed memory.
    Released,
    // Possible reference to released/freed memory.
    PossiblyReleased
  };

  const Stmt *S;
  Kind K;
  const FunctionDecl *FD;
  std::string OriginalVarName;

  PGRefState(Kind k, const Stmt *s, const FunctionDecl *fd, std::string varName)
      : S(s), K(k), FD(fd), OriginalVarName(varName) {}

public:
  const std::string& getVarName() const { return OriginalVarName; }
  bool isReleased() const { return K == Released; }
  bool isPossiblyReleased() const { return K == PossiblyReleased; }
  const Stmt *getStmt() const { return S; }
  const FunctionDecl *getFunction() const { return FD; }

  bool operator==(const PGRefState &X) const {
    return K == X.K && S == X.S && FD == X.FD 
           && OriginalVarName == OriginalVarName;
  }

  static PGRefState getReleased(const Stmt *s, const FunctionDecl *fd, 
                                std::string varName = "") {
    return PGRefState(Released, s, fd, varName);
  }
  static PGRefState getPossiblyReleased(const Stmt *s, 
                                        const FunctionDecl *fd, 
                                        std::string varName = "") {
    return PGRefState(PossiblyReleased, s, fd, varName);
  }
  
  void Profile(llvm::FoldingSetNodeID &ID) const {
    ID.AddInteger(K);
    ID.AddPointer(S);
    ID.AddPointer(FD);
  }

  LLVM_DUMP_METHOD void dump(raw_ostream &OS) const {
    switch (K) {
#define CASE(ID) case ID: OS << #ID; break;
    CASE(Released)
    CASE(PossiblyReleased)
    }
  }

  LLVM_DUMP_METHOD void dump() const { dump(llvm::errs()); }

};

// This map defines standard C memory management functions. We look out for them
// to not get in the way of the MallocChecker.
llvm::StringMap<int> CMemoryMap{
};

// Map representing strict functions: the function names are mapped to the index 
// of the parameter being freed.
llvm::StringMap<unsigned int> StrictMap{
};

// DEFINE HELPER STRUCTURES AND FUNCTIONS FOR THE DEPENDENT MAP

// This struct contains information about a dependent function.
struct DependencyInfo{
  // The position of the freed argument 
  unsigned int positionFreed;
  // The condition for making this function strict
  std::function<Tristate(CallEvent &, CheckerContext &)> isFreeing;
  // Defines whether the function becomes arbitrary when isFreeing is false
  bool isArbitrary = false;

  // Default constructor
  DependencyInfo() : positionFreed(0), isFreeing([](CallEvent &, 
                     CheckerContext &) { return False; }) {}

  DependencyInfo(int positionFreed, bool isArbitrary, 
                 std::function<Tristate(CallEvent &, CheckerContext &)> f)
    : positionFreed(positionFreed), isFreeing(f), isArbitrary(isArbitrary) {}
};

// Method to retrieve a field of a structure represented by the symbolic value 
// via its field name. 
SVal getFieldSVal(CheckerContext &C, SVal val, std::string fieldName){

  ProgramStateRef state = C.getState();
  const MemRegion *baseRegion = val.getAsRegion(); 
  if (baseRegion == nullptr)
    return UndefinedVal();
  // cast to TypedValueRegion to get the struct type
  const TypedValueRegion *typedRegion = dyn_cast<TypedValueRegion>(baseRegion);
  if (!typedRegion) 
    return UndefinedVal();
  // retrieve the type to detect objects like structs and retrieve the
  // declaration of the record
  QualType structType = typedRegion->getValueType();
  const RecordType *recordType = structType->getAsStructureType();
  if (!recordType) 
    return UndefinedVal();
  const RecordDecl *recordDecl = recordType->getDecl();
  if (!recordDecl)
    return UndefinedVal();

  // iterate over the field declarations in the record to find the field
  for (const FieldDecl *field : recordDecl->fields()) {
    // we found it, return the field as a symbolic value
    if (field->getName() == fieldName) {
      const FieldRegion *fieldRegion = C.getSValBuilder().getRegionManager()
                                        .getFieldRegion(field, typedRegion);
      return state->getSVal(fieldRegion);
    }
  }

  // field has not been found
  return UndefinedVal();
}

// Check whether a symbolic value represents a concrete integer and satisfies
// the conditions defined by the comparator. The comparator should be defined as 
// follows: [](const llvm::ASPInt &x){ condition -> e.g. return x==0; }
template<typename Comparator>
Tristate checkConcreteInt(SVal SValToCheck, Comparator comparator){
  // if the value is a concrete integer, compare it, return Undefined otherwise
  if (std::optional<nonloc::ConcreteInt> intVal = 
                                    SValToCheck.getAs<nonloc::ConcreteInt>()) {
    const llvm::APSInt &val = intVal->getValue();
    if (comparator(val))
      return True;
     else
      return False;
    } else {
      return Undefined;
  }
}

// helper function for debugging SVals
void printSVal(const SVal &sval) {
    if (auto concreteInt = sval.getAs<nonloc::ConcreteInt>()) {
        llvm::errs() << "ConcreteInt: " << concreteInt->getValue() << "\n";
    } else if (auto symbol = sval.getAs<nonloc::SymbolVal>()) {
        llvm::errs() << "SymbolVal: ";
        symbol->getSymbol()->dump();
    } else if (auto loc = sval.getAs<Loc>()) {
        llvm::errs() << "Location: ";
        loc->dump();
    } else if (sval.isUndef()) {
        llvm::errs() << "Undefined\n";
    } else if (sval.isUnknown()) {
        llvm::errs() << "Unknown\n";
    } else {
        llvm::errs() << "Other SVal type\n";
        sval.dump();
    }
}

// Map holding all dependent functions: maps function names to DependencyInfo.
// The callback to isFreeing will always extract the parameter the free is 
// dependent on and determine the condition. When the condition can not be 
// determined, Undefined is returned. For clarity reasons before every entry a 
// comment briefly describes what we check for.
// To better understand what is happening here, it is highly recommended to look
// at the source code of the functions at https://github.com/postgres/postgres or
// https://doxygen.postgresql.org/.
llvm::StringMap<DependencyInfo> DependentMap{
};

// Map for arbitrary functions: maps the function name to the index being 
// (potentially) freed
llvm::StringMap<unsigned int> ArbitraryMap{
};

// Set containing functions where the return value
// should be reassigned. 
llvm::StringSet<> ReassigningSet{
};

// Set containing functions where the return value
// signifies whether the parameter has been freed.
llvm::StringSet<> BooleanSet{
};

// Set of functions to be ignored for double-free
llvm::StringSet<> IgnoreDouble{
};

// Map of functions to be ignored for use-after-free
llvm::StringMap<unsigned int> IgnoreUse{
};

// Map of functions to be ignored alltogether
llvm::StringSet<> IgnoreAlltogether{
};

// Helper function: retrieves the variable declaration from an expression and 
// returns the name.
std::string getNameFromExpression(const Expr * Expr){
  if (!Expr)  
    return "";
  if (const DeclRefExpr *DRE = dyn_cast<DeclRefExpr>(Expr)) {
      if (const ValueDecl *VD = DRE->getDecl()) {
          return VD->getNameAsString();
      }
  }
  // recurse until there are no casts
  else if (const CastExpr *CE = dyn_cast<CastExpr>(Expr)) {
      return getNameFromExpression(CE->getSubExpr());
  }
  return "";
}

void PostgresChecker::HandleUseAfterFree(CheckerContext &C, SourceRange Range,
                                         const PGRefState *RS, 
                                         std::string varName, 
                                         Category Cat) const{

  BugType *BT;
  // the message to be emitted as a warning
  std::string message;
  switch(Cat){
    case (Strict):
      message = "Attempt to use released memory";
      if (!BT_Free_Strict)
        BT_Free_Strict.reset(new BugType(this, message));
      BT = BT_Free_Strict.get();
    break;
    // we should not be here, this could be handled better (maybe introduce 
    // another enum entry?)
    case (Dependent):
      return;
    case (Arbitrary):
      message = "Attempt to use potentially released memory";
      if (!BT_Free_Arbitrary)
        BT_Free_Arbitrary.reset(new BugType(this, message));
      BT = BT_Free_Arbitrary.get();
    break;
  }
  // add the variable to the message name if it exists
  if (!varName.empty())
    message = message + ": " + varName;
  emitReport(RS, BT, C, message);
}

void PostgresChecker::HandleDoubleFree(CheckerContext &C, SourceRange Range, 
                                       const PGRefState *RS, std::string varName, 
                                       Category FirstFreeCat, Category Cat) const{

  BugType *BT;
  // the message to be emitted as a warning
  std::string message;
  switch(Cat){
    case (Strict):
      if (FirstFreeCat == Arbitrary)
        message = "Attempt to free potentially released memory";
      else
        message = "Attempt to free released memory";
      if (!BT_Free_Strict)
        BT_Free_Strict.reset(new BugType(this, message));
      BT = BT_Free_Strict.get();
    break;
    // we should not be here, this could be handled better (maybe introduce 
    // another enum entry?)
    case (Dependent):
      return;
    case (Arbitrary):
      if (FirstFreeCat == Arbitrary)
        message = "Possible attempt to free potentially released memory";
      else
        message = "Possible attempt to free released memory";
      if (!BT_Free_Arbitrary)
        BT_Free_Arbitrary.reset(new BugType(this, message));
      BT = BT_Free_Arbitrary.get();
    break;

  }
  // add the variable to the message name if it exists
  if (!varName.empty())
    message = message + ": " + varName;
  emitReport(RS, BT, C, message);
}

// If the function is freeing -> call HandleFree; otherwise, call 
// checkUseAfterFree
void PostgresChecker::checkPreCall(const CallEvent &Call, CheckerContext &C) const {

  const FunctionDecl *FD = dyn_cast_or_null<FunctionDecl>(Call.getDecl());
  if (!FD)
    return;
  // if the function has a body, we return. If there is a call to a freeing 
  // function inside we see it anyways

   if (FD->getNameAsString() == "free"){
    llvm::outs() << "FOUND FREE\n";
    const LocationContext *LCtx = C.getLocationContext();
    const LocationContext *ParentCtx = LCtx->getParent();

    if (LCtx){
      if (const FunctionDecl *LCFunc = dyn_cast<FunctionDecl>(LCtx->getDecl())){
        llvm::outs() << "Caller: " << LCFunc->getNameAsString() << "\n";
      }
    }

    if (ParentCtx) {
      if (const FunctionDecl *ParentFunc = dyn_cast<FunctionDecl>(ParentCtx->getDecl())) {
        llvm::outs() << "Parent caller: " << ParentFunc->getNameAsString() << "\n";
      }
  }
  }

  if (FD->hasBody()) 
    return;

  if (IgnoreAlltogether.contains(FD->getNameAsString()))
    return;

  // look up the function name in the maps
  if (StrictMap.contains(FD->getName()) 
    || DependentMap.contains(FD->getName()) 
    || ArbitraryMap.contains(FD->getName())){

    // check whether we have access to a valid expression (and not, e.g., void)
    if (!Call.getOriginExpr())
      return;

    // handle strict functions
    if (StrictMap.contains(FD->getName())){
      HandleFree(Call, C, Strict);
      return;
    }
    // handle dependent functions
    if (DependentMap.contains(FD->getName())){
      HandleFree(Call, C, Dependent);
      return;
    }
    // handle arbitrary functions
    if (ArbitraryMap.contains(FD->getName())){
        HandleFree(Call, C, Arbitrary);
      return;
    }
    // this is pure paranoia
    return;
  }

  // we encountered a non-freeing function, for every parameter retrieve the 
  // symbolic value and, if it is a location, check for use-after-free
  for (unsigned I = 0, E = Call.getNumArgs(); I != E; ++I) {
    // ignore special cases
    if (IgnoreUse.contains(FD->getNameAsString()) && I == IgnoreUse.lookup(FD->getNameAsString()))
      continue;
    SVal ArgSVal = Call.getArgSVal(I);
    if (isa<Loc>(ArgSVal)) {
      SymbolRef Sym = ArgSVal.getAsSymbol();
      if (!Sym)
        continue;
      checkUseAfterFree(Sym, getNameFromExpression(Call.getArgExpr(I)), C, 
                        Call.getArgExpr(I));
    }
  }
}

void PostgresChecker::HandleFree(const CallEvent &Call, CheckerContext &C, 
                                 Category Cat) const{

  // no argument means nothing to check
  if (Call.getNumArgs() == 0)
        return;
  const FunctionDecl *FD = dyn_cast_or_null<FunctionDecl>(Call.getDecl());
  if (!FD)
    return;

  SVal ArgVal;
  // keep track of the expression we found to add the name of the variable to 
  // a potential warning
  const Expr *ArgExpr;
  switch (Cat){
    // strict function -> get the position of the argument and retrieve it
    case (Strict): {
      auto Position = StrictMap.lookup(FD->getName());
      if (Call.getNumArgs() <= Position)
        return;
      ArgExpr = Call.getArgExpr(Position);
      if (!ArgExpr)
        return;
      ArgVal = C.getSVal(ArgExpr);
      break;
    }
    // dependent functions:
    //   - retrieve the DependencyInfo
    //   - call Info.isFreeing(): if True, handle function as strict
    //   - if Undefined or not freeing and the Info.isArbitrary fallback option
    //     is set, treat the function as arbitrary
    //   - otherwise do nothing
    //   - if we do something, get position of the argument and retrieve it
    case (Dependent): {
      auto It = DependentMap.find(FD->getName());
      if (It != DependentMap.end()) {
        DependencyInfo Info = It->second;
        if (Call.getNumArgs() <= Info.positionFreed)
          return;
        auto result = Info.isFreeing(const_cast<CallEvent &>(Call), C);
        //function is freeing
        if (result == True){
          Cat = Strict;
        // function is not freeing
        } else if (result == False){
          //fall back to arbitrary?
          if (Info.isArbitrary)
            Cat = Arbitrary;
          //function does not free at all
          else
           return;
        // ifFreeing could not be determined
        } else
            Cat = Arbitrary;
        ArgExpr = Call.getArgExpr(Info.positionFreed);
        if (!ArgExpr)
          return;
        ArgVal = C.getSVal(ArgExpr);
        break;
      }
      // we did not retrieve anything
      return;
    }
    // arbitrary function -> get the position of the argument and retrieve it
    case (Arbitrary): {
      auto Position = ArbitraryMap.lookup(FD->getName());
      if (Call.getNumArgs() <= Position)
        return;
      ArgExpr = Call.getArgExpr(Position);
      if (!ArgExpr)
        return;
      ArgVal = C.getSVal(ArgExpr);
      break; // doing this for safety reasons in case enum gets expanded
    }
  }

  if (ArgVal.isUnknownOrUndef())
    return;
  const MemRegion *R = ArgVal.getAsRegion();
  if (!R)
    return;
  // get parent expression to have access to the source location
  const Expr *ParentExpr = Call.getOriginExpr();
  if (!ParentExpr)
    return;

  // remove casts and retrieve the base symbolic region
  R = R->StripCasts();
  const SymbolicRegion *SrBase = dyn_cast<SymbolicRegion>(R->getBaseRegion());
  if (!SrBase)
    return;

  ProgramStateRef State = C.getState();
  if (!State)
    return;
  // look up the symbol reference in the RegionStatePG map. If found, handle 
  // double-free
  SymbolRef SymBase = SrBase->getSymbol();
  const PGRefState *RsBase = State->get<RegionStatePG>(SymBase);
  if (RsBase){
    // if both the old and the new functions are C functions ignore
    // -> we don't want to get in the way of the MallocChecker
    if (CMemoryMap.contains(RsBase->getFunction()->getName()) 
      && CMemoryMap.contains(FD->getName()))
      return;
    // determine the quality of the double-free
    Category CatFirst = RsBase->isReleased() ? Strict : Arbitrary;
    if (!IgnoreDouble.contains(FD->getNameAsString()))
      HandleDoubleFree(C, ParentExpr->getSourceRange(), RsBase, 
                       getNameFromExpression(ArgExpr), CatFirst, Cat);
  }

  // the variable name to be used in a potential warning
  std::string VarName = getNameFromExpression(ArgExpr);

  // depending on the category of the freeing function set a released or possibly 
  // released state
  switch (Cat){
    case Strict:
      State = State->set<RegionStatePG>(SymBase, PGRefState::getReleased(
                                                        ParentExpr, FD, VarName));
      break;
    case Dependent:
      return;// We should never get here (could this be handled better?)
    case Arbitrary:
      State = State->set<RegionStatePG>(SymBase, PGRefState::getPossiblyReleased(
                                                        ParentExpr, FD, VarName));
      break;
    default:
      return;
  }

  // add the state to the checker context
  C.addTransition(State);
}

// Check whether the location accessed is a freed symbolic region.
void PostgresChecker::checkLocation(SVal l, bool isLoad, const Stmt *S,
                                  CheckerContext &C) const {
  SymbolRef Sym = l.getLocSymbolInBase();
  if (Sym){
    std::string varName = "";
    // try to extract the variable name from the variable declaration
    if (auto loc = l.getAs<Loc>()) {
      if (const MemRegion *region = loc->getAsRegion()) {
        if (const VarRegion *varRegion = dyn_cast<VarRegion>(region)) {
            const VarDecl *varDecl = varRegion->getDecl();
            varName = varDecl->getName();
        }
      }
    }
    checkUseAfterFree(Sym, varName, C, S);
  }
}

// Check for use-after-free for return value.
void PostgresChecker::checkPreStmt(const ReturnStmt *S, CheckerContext &C) const {
  if (!S)
    return;
  const Expr *E = S->getRetValue();
  if (!E)
    return;
  SVal RetVal = C.getSVal(E);
  SymbolRef Sym = RetVal.getAsSymbol();
  // we might deal with composite objects -> look at the region, if it is a field 
  // or array element, retrieve the base region and extract the symbol
  if (!Sym)
    if (const MemRegion *MR = RetVal.getAsRegion())
      if (isa<FieldRegion, ElementRegion>(MR))
        if (const SymbolicRegion *BMR =
              dyn_cast<SymbolicRegion>(MR->getBaseRegion()))
          Sym = BMR->getSymbol();
  if (Sym)
    checkUseAfterFree(Sym, getNameFromExpression(E), C, E);
}

// Check whether the memory region the symbolic reference is pointing to has been
// freed -> look into the RegionStateusersPG map and handle strict and arbitrary cases
bool PostgresChecker::checkUseAfterFree(SymbolRef Sym, std::string varName, 
                                        CheckerContext &C, const Stmt * S) const{
  const PGRefState *RS = C.getState()->get<RegionStatePG>(Sym);
  // no use-after-free
  if (!RS)
    return false;
  if (RS && RS->isReleased()) {
    HandleUseAfterFree(C, S->getSourceRange(), RS, varName, Strict);
    return true;
  }
  if (RS && RS->isPossiblyReleased()) {
    HandleUseAfterFree(C, S->getSourceRange(), RS, varName, Arbitrary);
    return true;
  }
  return false;
}

// Emit a basic bug report with message
void PostgresChecker::emitReport(const PGRefState *RS, BugType *BT, 
                                 CheckerContext &C, std::string message) const{
  if (!BT)
    return;
  // One could also argue, that we should use a fatal error node here for strict
  // functions and a non-fatal one for arbitrary ones. Since MallocChecker uses
  // non-fatal for 'strict' cases, we follow suite.
  ExplodedNode *EN = C.generateNonFatalErrorNode(C.getState(), this);
  if (!EN) 
    return;

  // get location information for the current site and create the report
  PathDiagnosticLocation PDLoc = PathDiagnosticLocation::create(
    EN->getLocation(),  
    C.getSourceManager()
  );
  auto R = std::make_unique<BasicBugReport>(*BT, message,PDLoc);

  // if, for some reason, the PGRefState is invalid, emit a report without 
  // information about the free site
  if (!RS || !RS->getStmt() || !RS->getFunction()){
    C.emitReport(std::move(R));
    return;
  }

  // get location information for the free site
  PathDiagnosticLocation PDLocOriginal = PathDiagnosticLocation::createBegin(
    RS->getStmt(),
    C.getSourceManager(),
    C.getLocationContext()
  ); 
  const FunctionDecl *FD = RS->getFunction();

  // if the variable name exists add (varName) to the message
  std::string addition = RS->getVarName().empty() ? "" : 
                         (" (" + RS->getVarName() + ")");

  // add warning note for reassigning functions
  if (ReassigningSet.contains(FD->getNameAsString())){
    R->addNote(("The return value should probably be reassigned" + addition), PDLocOriginal);
    // add warning note for functions returning a boolean
  } else if (BooleanSet.contains(FD->getNameAsString())){
    R->addNote(("The return value should probably be checked"), PDLocOriginal);
    // add a note about the free site to the report
  } else {
    R->addNote("Freeing function" + (FD ? (": " + FD->getNameAsString() + addition) 
                                   : "<unknown>"), PDLocOriginal);
  }

  C.emitReport(std::move(R));
}

namespace clang {
namespace ento {
// Register the checker within the llvm-project context
void registerPostgresChecker(CheckerManager &mgr) {
    

  mgr.registerChecker<PostgresChecker>();
}

bool shouldRegisterPostgresChecker(const CheckerManager &mgr) {
  return true;
}
// Register the checker as an extern .so file:
//   - uncomment all the lines below
//   - comment out the line above up to but not including the namespaces
//extern "C" void clang_registerCheckers(CheckerRegistry &registry) {
  //registry.addChecker<PostgresChecker>(
      //"postgres.PostgresChecker",
      //"Checks for use-after-free and double-free in PostgreSQL",
      //"");
//}
//extern "C"
//const char clang_analyzerAPIVersionString[] = CLANG_ANALYZER_API_VERSION_STRING;

} // namespace ento
} // namespace clang
