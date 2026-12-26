// LD_PRELOAD shim for the signal-conformance fixture: fsync and fdatasync on
// a file that is not on tmpfs take SLOW_FSYNC_MS longer, the way they do on a
// disk shared with heavy writers (the self-hosted runner's Rust builds).
//
// workerd holds a Durable Object's response (a websocket 101, a join's
// welcome) until the storage writes made before it are durable, and its
// local SQLite storage syncs each commit. With the state on a busy disk a
// connect waited longer than the client's 5 s request timeout. The fixture
// keeps that state on tmpfs, where a sync waits on nothing; this shim is how
// the workflow proves it does (fsync on tmpfs is never delayed here, as it is
// never delayed by a busy disk).
//
//   cc -shared -fPIC -O2 -o slow_fsync.so slow_fsync.c -ldl
//   SLOW_FSYNC_MS=1000 LD_PRELOAD=$PWD/slow_fsync.so npx wrangler dev ...
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/vfs.h>
#include <time.h>
#include <linux/magic.h>
static void maybe_wait(int fd) {
  const char *ms = getenv("SLOW_FSYNC_MS");
  if (!ms) return;
  struct statfs s;
  if (fstatfs(fd, &s) == 0 && s.f_type == TMPFS_MAGIC) return;
  long v = atol(ms);
  struct timespec t = { v / 1000, (v % 1000) * 1000000L };
  nanosleep(&t, 0);
}
int fsync(int fd) { static int (*r)(int); if (!r) r = dlsym(RTLD_NEXT, "fsync"); maybe_wait(fd); return r(fd); }
int fdatasync(int fd) { static int (*r)(int); if (!r) r = dlsym(RTLD_NEXT, "fdatasync"); maybe_wait(fd); return r(fd); }
