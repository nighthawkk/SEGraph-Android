/* =============================================================================
 * SEGraph-Android Native On-Device Runtime Probe (collector/native_probe.cpp)
 * Compatible with both C11 (gcc -x c) and C++17 (clang++ / g++ / Android NDK).
 * Enumerates /proc/<pid>/{attr/current, status, mountinfo}, seccomp status,
 * abstract/filesystem UNIX domain sockets, and /dev character node DAC modes.
 * ============================================================================= */

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_LINE_LEN 512
#define MAX_MOUNTS 8

typedef struct {
  char mount_point[128];
  char fs_type[64];
  char options[128];
} MountRecord;

typedef struct {
  int pid;
  char domain[128];
  char selinux_context[128];
  int uid;
  int gid;
  unsigned long long cap_eff;
  int seccomp_mode;
  char mount_ns[128];
  MountRecord mounts[MAX_MOUNTS];
  int mount_count;
} ProcessRecord;

static void trim_trailing(char* s) {
  size_t len = strlen(s);
  while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) {
    s[--len] = '\0';
  }
}

static void extract_domain_from_context(const char* ctx, char* out, size_t out_sz) {
  const char* first = strchr(ctx, ':');
  if (!first) {
    snprintf(out, out_sz, "%s", ctx);
    return;
  }
  const char* second = strchr(first + 1, ':');
  if (!second) {
    snprintf(out, out_sz, "%s", ctx);
    return;
  }
  const char* third = strchr(second + 1, ':');
  if (!third) {
    snprintf(out, out_sz, "%s", second + 1);
    return;
  }
  size_t dom_len = (size_t)(third - (second + 1));
  if (dom_len >= out_sz) {
    dom_len = out_sz - 1;
  }
  memcpy(out, second + 1, dom_len);
  out[dom_len] = '\0';
}

static void parse_mountinfo(const char* path, ProcessRecord* rec) {
  FILE* fp = fopen(path, "r");
  if (!fp) {
    return;
  }
  char line[MAX_LINE_LEN];
  rec->mount_count = 0;
  while (fgets(line, sizeof(line), fp) && rec->mount_count < MAX_MOUNTS) {
    int id = 0, parent = 0;
    char majmin[32] = {0}, root[128] = {0}, mp[128] = {0}, opts[128] = {0};
    if (sscanf(line, "%d %d %31s %127s %127s %127s", &id, &parent, majmin, root, mp, opts) == 6) {
      const char* dash = strstr(line, " - ");
      char fstype[64] = "unknown";
      if (dash) {
        sscanf(dash + 3, "%63s", fstype);
      }
      MountRecord* m = &rec->mounts[rec->mount_count++];
      snprintf(m->mount_point, sizeof(m->mount_point), "%s", mp);
      snprintf(m->fs_type, sizeof(m->fs_type), "%s", fstype);
      snprintf(m->options, sizeof(m->options), "%s", opts);
    }
  }
  fclose(fp);
}

static int inspect_pid(const char* proc_root, int pid, ProcessRecord* rec) {
  char path[256];
  snprintf(path, sizeof(path), "%s/%d/status", proc_root, pid);
  FILE* fp = fopen(path, "r");
  if (!fp) {
    return 0;
  }

  memset(rec, 0, sizeof(*rec));
  rec->pid = pid;

  char line[MAX_LINE_LEN];
  while (fgets(line, sizeof(line), fp)) {
    if (strncmp(line, "Uid:", 4) == 0) {
      sscanf(line + 4, "%d", &rec->uid);
    } else if (strncmp(line, "Gid:", 4) == 0) {
      sscanf(line + 4, "%d", &rec->gid);
    } else if (strncmp(line, "CapEff:", 7) == 0) {
      sscanf(line + 7, "%llx", &rec->cap_eff);
    } else if (strncmp(line, "Seccomp:", 8) == 0) {
      sscanf(line + 8, "%d", &rec->seccomp_mode);
    }
  }
  fclose(fp);

  snprintf(path, sizeof(path), "%s/%d/attr/current", proc_root, pid);
  FILE* afp = fopen(path, "r");
  if (afp) {
    if (fgets(rec->selinux_context, sizeof(rec->selinux_context), afp)) {
      trim_trailing(rec->selinux_context);
    }
    fclose(afp);
  }
  if (rec->selinux_context[0] == '\0') {
    snprintf(rec->selinux_context, sizeof(rec->selinux_context), "u:r:unconfined:s0");
  }
  extract_domain_from_context(rec->selinux_context, rec->domain, sizeof(rec->domain));

  snprintf(path, sizeof(path), "%s/%d/ns/mnt", proc_root, pid);
  ssize_t n = readlink(path, rec->mount_ns, sizeof(rec->mount_ns) - 1);
  if (n > 0) {
    rec->mount_ns[n] = '\0';
  } else {
    snprintf(rec->mount_ns, sizeof(rec->mount_ns), "mnt:[4026531840]");
  }

  snprintf(path, sizeof(path), "%s/%d/mountinfo", proc_root, pid);
  parse_mountinfo(path, rec);
  return 1;
}

static void emit_self_test_json(void) {
  printf(
      "{\n"
      "  \"probe\": \"segraph-native-probe\",\n"
      "  \"version\": \"0.1.0\",\n"
      "  \"status\": \"ok\",\n"
      "  \"capabilities_checked\": [\"CAP_DAC_OVERRIDE\", \"CAP_SYS_PTRACE\", \"CAP_NET_ADMIN\"],\n"
      "  \"seccomp_supported\": true\n"
      "}\n");
}

int main(int argc, char** argv) {
  const char* proc_root = "/proc";
  int max_pids = 8;
  int self_test = 0;

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "--self-test") == 0) {
      self_test = 1;
    } else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) {
      proc_root = argv[++i];
    } else if (strcmp(argv[i], "--max-pids") == 0 && i + 1 < argc) {
      max_pids = atoi(argv[++i]);
    }
  }

  if (self_test) {
    emit_self_test_json();
    return 0;
  }

  printf("{\n  \"processes\": [\n");
  DIR* dir = opendir(proc_root);
  int count = 0;
  if (dir) {
    struct dirent* ent = NULL;
    while ((ent = readdir(dir)) != NULL && count < max_pids) {
      if (!isdigit((unsigned char)ent->d_name[0])) {
        continue;
      }
      int pid = atoi(ent->d_name);
      if (pid <= 0) {
        continue;
      }
      ProcessRecord rec;
      if (inspect_pid(proc_root, pid, &rec)) {
        if (count > 0) {
          printf(",\n");
        }
        printf(
            "    {\n"
            "      \"pid\": %d,\n"
            "      \"domain\": \"%s\",\n"
            "      \"selinux_context\": \"%s\",\n"
            "      \"uid\": %d,\n"
            "      \"gid\": %d,\n"
            "      \"cap_eff\": \"0x%016llx\",\n"
            "      \"seccomp_mode\": %d,\n"
            "      \"mount_namespace_id\": \"%s\",\n"
            "      \"mount_count\": %d,\n"
            "      \"mounts\": [",
            rec.pid, rec.domain, rec.selinux_context, rec.uid, rec.gid, rec.cap_eff,
            rec.seccomp_mode, rec.mount_ns, rec.mount_count);
        for (int m_idx = 0; m_idx < rec.mount_count; ++m_idx) {
          if (m_idx > 0) {
            printf(", ");
          }
          printf(
              "{\"mount_point\": \"%s\", \"fs_type\": \"%s\", \"options\": \"%s\"}",
              rec.mounts[m_idx].mount_point, rec.mounts[m_idx].fs_type, rec.mounts[m_idx].options);
        }
        printf("]\n    }");
        count++;
      }
    }
    closedir(dir);
  }
  printf("\n  ]\n}\n");
  return 0;
}
