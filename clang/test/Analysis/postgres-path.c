// RUN: %clang_analyze_cc1 -verify %s -analyzer-output=text \
// RUN:   -analyzer-checker=core,postgres.PostgresChecker

typedef __typeof(sizeof(int)) size_t;
void *palloc(size_t);
void pfree(void *);
void use(int *p);

typedef struct Path { int x; } Path;
typedef struct RelOptInfo { int y; } RelOptInfo;
void add_partial_path(RelOptInfo *parent_rel, Path *new_path);
void use_path(Path *path);

// The free happens inside a function the analyzer inlines. The path must show
// the call and the point where the memory is released, not just the use.
static void release(int *p) {
  // Both bugs below go through this free, so each note appears twice.
  pfree(p); // expected-note 2 {{Freeing function: pfree (p)}}
            // expected-note@-1 2 {{Memory is released by call to 'pfree'}}
}

void free_in_callee(void) {
  int *p = palloc(sizeof(int));
  release(p); // expected-note{{Calling 'release'}}
              // expected-note@-1{{Returning from 'release'}}
  use(p); // expected-warning{{Attempt to use released memory: p}}
          // expected-note@-1{{Attempt to use released memory: p}}
}

// Arbitrary functions are shown as possibly releasing the memory.
void possibly_released(RelOptInfo *rel) {
  Path *path = palloc(sizeof(Path));
  add_partial_path(rel, path); // expected-note{{Freeing function: add_partial_path (path)}}
                               // expected-note@-1{{Memory is possibly released by call to 'add_partial_path'}}
  use_path(path); // expected-warning{{Attempt to use potentially released memory: path}}
                  // expected-note@-1{{Attempt to use potentially released memory: path}}
}

// A double free reports the first free on the path, not the second one again.
void double_free_in_callee(void) {
  int *p = palloc(sizeof(int));
  release(p); // expected-note{{Calling 'release'}}
              // expected-note@-1{{Returning from 'release'}}
  pfree(p); // expected-warning{{Attempt to free released memory: p}}
            // expected-note@-1{{Attempt to free released memory: p}}
}
