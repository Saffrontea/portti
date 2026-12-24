/* ptcatdb: portti URL categories (Rust, crate catdb). JSON in, JSON out.
 * Returned strings (except ptcatdb_taxonomy) are freed with ptcatdb_free.
 * Answers are {"ok": ...} or {"error": "..."}. Keep in step with src/ffi.rs. */
#ifndef PTCATDB_H
#define PTCATDB_H

typedef struct Handle ptcatdb_t;

const char *ptcatdb_taxonomy(void);
char *ptcatdb_build(const char *req_json);
char *ptcatdb_manifest(const char *version_dir);
ptcatdb_t *ptcatdb_open(const char *version_dir, char **err);
char *ptcatdb_info(const ptcatdb_t *db);
void ptcatdb_close(ptcatdb_t *db);
char *ptcatdb_classify(const ptcatdb_t *db, const char *req_json);
char *ptcatdb_list(const ptcatdb_t *db, const char *req_json);
char *ptcatdb_diff(const ptcatdb_t *old_db, const ptcatdb_t *new_db, const char *req_json);
char *ptcatdb_check_spec(const char *spec_json);
void ptcatdb_free(char *s);

#endif
