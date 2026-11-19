/**
 * test_target.cpp — minirec: a tiny binary-record inspector.
 *
 * Reads one 8-byte record from stdin and walks it end to end:
 * parse the header, validate the fields, process the selected section
 * through small focused handlers (checksum, table fill, copy, stats,
 * text scan, log, report), then print a one-line summary.
 *
 * Record layout (little-endian, 1 byte each):
 *   buf[0] : record kind — size class the record belongs to
 *   buf[1] : header flags — must be non-zero; zero traps below
 *   buf[2] : section selector (1..10 choose a handler, 0/11+ fall through
 *            to the kind-class path)
 *   buf[3] : probe byte — payload sample the section handler works on
 *   buf[4..7] : reserved (ignored)
 *
 * Kind-class path (buf[0]):
 *   <= 199        common record,   <= 240 uncommon record,
 *   <= 253        rare record,      == 254 edge record,
 *   == 255        abort (malformed stream)
 */

#include <iostream>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <mutex>
#include <atomic>

// ── Record model ─────────────────────────────────────────────────────────────
struct RecordHeader {
    uint8_t kind;
    uint8_t flags;
    uint8_t section;
    uint8_t probe;
};

RecordHeader parse_header(const uint8_t raw[8]) {
    RecordHeader hdr;
    hdr.kind = raw[0];
    hdr.flags = raw[1];
    hdr.section = raw[2];
    hdr.probe = raw[3];
    return hdr;
}

// Map the top two kind bits to a size-class name for the summary line.
const char* kind_name(uint8_t kind) {
    const char* name = nullptr;
    switch (kind >> 6) {
        case 0:  name = "tiny"; break;
        case 1:  name = "small"; break;
        case 2:  name = "large"; break;
        default: name = "huge"; break;
    }
    return name;
}

// ── Checksum helpers ─────────────────────────────────────────────────────────
int scale_add(int value, int weight) {
    int scaled = value * weight;
    int shifted = scaled + value;
    return shifted;
}

int combine_sums(int a, int b, int c) {
    int product = a * b;
    int total = product + c;
    return total;
}

int widen_adjust(int base, int factor) {
    int widened = base * factor;
    return widened * 2;
}

// ── Field-table helpers ──────────────────────────────────────────────────────
void fill_table(int* table, int count) {
    for (int i = 0; i < count; i++) {
        table[i] = i * 2;
    }
}

int accumulate_fields(const int* table, int count) {
    int total = 0;
    for (int i = 0; i < count; i++) {
        total = total + table[i];
    }
    return total;
}

void copy_field(char* dst, const char* src, int len) {
    for (int i = 0; i < len; i++) {
        dst[i] = src[i];
    }
}

// ── Validation helpers ───────────────────────────────────────────────────────
void check_flags(int flags) {
    if (flags < 0) {
        abort();
    }
    try {
        if (flags == 42) {
            throw std::runtime_error("reserved flags value");
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
    }
}

int safe_ratio(int numerator, int divisor) {
    if (divisor == 0) {
        return -1;
    }
    return numerator / divisor;
}

int scale_ratio(int value, int divisor, int weight) {
    int den = divisor;
    if (den == 0) {
        den = 1;
    }
    int scaled = value * weight;
    return scaled / den;
}

// ── Scratch-blob helpers (allocate → use → release) ─────────────────────────
void* acquire_scratch(size_t size) {
    void* buf = malloc(size);
    if (buf == nullptr) {
        return nullptr;
    }
    memset(buf, 0xA5, size);
    return buf;
}

int use_scratch(int val) {
    int* data = new int[4];
    data[0] = val;
    data[1] = val * 2;
    data[2] = val + 10;
    data[3] = val - 5;
    int sum = data[0] + data[1];
    delete[] data;
    data = nullptr;
    return sum;
}

void fill_scratch_text(const char* input, int len) {
    char* buf = (char*)malloc(len + 1);
    if (buf == nullptr) {
        return;
    }
    strncpy(buf, input, len);
    buf[len] = '\0';
    std::cout << "blob_text: " << buf << std::endl;
    free(buf);
}

// ── Indexed-table helpers (clamped access, range sum, bounded copy) ──────────
int clamp_index(int index, int count) {
    if (index < 0) {
        index = 0;
    }
    if (index >= count) {
        index = count - 1;
    }
    return index;
}

int fetch_cell(const int* table, int count, int index) {
    return table[clamp_index(index, count)];
}

void store_cell(int* table, int count, int index, int value) {
    table[clamp_index(index, count)] = value;
}

int sum_range(const int* table, int count, int from, int to) {
    (void)count;
    int total = 0;
    for (int i = from; i < to; i++) {
        total += table[i];
    }
    return total;
}

void copy_name(char* dst, int capacity, const char* src, int wanted) {
    int take = wanted;
    if (take > capacity - 1) {
        take = capacity - 1;
    }
    if (take == capacity) {
        take = capacity - 1;
    }
    strncpy(dst, src, take);
    dst[take] = '\0';
}

// ── Shared-stats helpers (mutex-guarded counters) ────────────────────────────
static int g_records = 0;
static std::mutex g_stats_mutex;
static std::atomic<int> g_last_kind{0};

void stats_add(int rounds) {
    for (int i = 0; i < rounds; i++) {
        std::lock_guard<std::mutex> guard(g_stats_mutex);
        g_records++;
    }
}

void stats_cas(int expected, int updated) {
    int seen = g_last_kind.load();
    if (seen == expected) {
        g_last_kind.store(updated);
    }
}

int stats_total(int base) {
    std::lock_guard<std::mutex> guard(g_stats_mutex);
    int snapshot = g_records;
    int total = snapshot + base;
    return total;
}

// ── Text-scan helpers ────────────────────────────────────────────────────────
int word_score(int base) {
    int result = 0;
    int weight = 1;
    int bonus = 0;
    result = base * weight + bonus;
    return result;
}

void scan_text(const char* text) {
    int length = 0;
    int count = 0;
    if (text != nullptr) {
        length = (int)strlen(text);
        for (int i = 0; i < length; i++) {
            count++;
        }
    }
    if (count == length) {
        std::cout << "text: len=" << length << " count=" << count << std::endl;
    }
}

// ── Loop-work helpers ────────────────────────────────────────────────────────
void sum_fields(const int* arr, int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        sum += arr[i];
    }
    std::cout << "fields: sum=" << sum << std::endl;
}

int count_text(const char* str, int len) {
    int count = 0;
    for (int i = 0; i < len; i++) {
        if (str[i] != '\0') {
            count++;
        }
    }
    return count;
}

void stamp_result(int* out, int n, int val) {
    for (int i = 0; i < n; i++) {
        out[i] = val;
    }
}

// ── Bulk-copy helpers ────────────────────────────────────────────────────────
void copy_records(int* dst, const int* src, int count) {
    memcpy(dst, src, count * sizeof(int));
}

void clear_shorts(short* buf, int n) {
    memset(buf, 0, n * sizeof(short));
}

void move_doubles(double* dst, double* src, int n) {
    memmove(dst, src, n * sizeof(double));
}

// ── Log helpers ──────────────────────────────────────────────────────────────
void log_line(const char* msg) {
    printf("%s", msg);
    printf("\n");
}

void log_tagged(const char* label, int val) {
    char buf[64] = {};
    snprintf(buf, sizeof(buf), "%s", label);
    printf("%s", buf);
    printf(": %d\n", val);
}

// ── Release helpers ──────────────────────────────────────────────────────────
void release_table(int* data, int n) {
    if (data == nullptr) {
        return;
    }
    for (int i = 0; i < n; i++) {
        data[i] = data[i] * 2;
    }
    delete[] data;
    data = nullptr;
}

void release_pair(int n) {
    int* buf = new int[n];
    for (int i = 0; i < n; i++) {
        buf[i] = i;
    }
    delete[] buf;
    buf = nullptr;
}

// ── Report helpers (append one line to the inspection log) ──────────────────
void flush_report(const char* line) {
    FILE* report = nullptr;
    report = fopen("/tmp/minirec.log", "a");
    if (report == nullptr) {
        return;
    }
    fprintf(report, "%s", line);
    fprintf(report, "\n");
    fclose(report);
}

void flush_summary(int total) {
    FILE* out = nullptr;
    char line[64] = {};
    snprintf(line, sizeof(line), "total=%d", total);
    out = fopen("/tmp/minirec.log", "a");
    if (out != nullptr) {
        fprintf(out, "%s", line);
        fprintf(out, "\n");
        fclose(out);
    }
}

// ── Section handlers: one per section id ─────────────────────────────────────
void handle_blob(uint8_t probe) {
    char name[16] = {};
    snprintf(name, sizeof(name), "blob_%d", probe);

    int* view = nullptr;
    void* scratch = acquire_scratch(probe % 64 + 8);
    (void)scratch;

    int total = use_scratch(probe);
    view = (int*)scratch;
    (void)view;

    fill_scratch_text(name, strlen(name));
    free(scratch);
    std::cout << "blob: total=" << total << std::endl;
}

void handle_table(uint8_t probe) {
    int table[8] = {10, 20, 30, 40, 50, 60, 70, 80};
    char line[32] = {};
    char sample[] = "TABLE_SAMPLE_DATA";

    int index = probe % 16;
    int cell = fetch_cell(table, 8, index);

    store_cell(table, 8, index, cell * 2);

    int* work = new int[8];
    for (int i = 0; i < 8; i++) {
        work[i] = table[i];
    }
    int check = accumulate_fields(work, 8);
    delete[] work;
    work = nullptr;

    int from = 0;
    int to = probe % 8 + 1;
    int sum = sum_range(table, 8, from, to);

    int span = 8 * (int)sizeof(int);
    (void)span;
    int wanted = probe % 40;
    copy_name(line, sizeof(line), sample, wanted);

    std::cout << "table: cell=" << cell << " sum=" << sum
              << " check=" << check << " line=" << line << std::endl;
}

void handle_stats(uint8_t probe) {
    int rounds = (probe % 8) + 1;

    stats_add(rounds);

    stats_cas(0, probe);
    stats_cas(probe, 0);

    int total = stats_total(probe);

    std::cout << "stats: records=" << g_records
              << " total=" << total << std::endl;
}

void handle_text(uint8_t probe) {
    int score = word_score(probe);
    char msg[32] = {};
    snprintf(msg, sizeof(msg), "text_%d", probe);
    scan_text(msg);
    std::cout << "text: score=" << score << std::endl;
}

void handle_ratio(uint8_t probe) {
    int a = safe_ratio(100, probe % 8);
    int b = scale_ratio(probe, probe % 4, 10);
    std::cout << "ratio: a=" << a << " b=" << b << std::endl;
}

void handle_loops(uint8_t probe) {
    int arr[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int out[8] = {};
    char tag[] = "LOOP_TEST";

    sum_fields(arr, (probe % 7) + 1);
    int found = count_text(tag, 9);
    stamp_result(out, (probe % 6) + 1, probe);
    std::cout << "loops: found=" << found << " out0=" << out[0] << std::endl;
}

void handle_copy(uint8_t probe) {
    int src[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int dst[8] = {};
    short sbuf[4] = {};
    double dsrc[4] = {1.1, 2.2, 3.3, 4.4};
    double ddst[4] = {};

    copy_records(dst, src, (probe % 7) + 1);
    clear_shorts(sbuf, 4);
    move_doubles(ddst, dsrc, (probe % 3) + 1);
    std::cout << "copy: dst0=" << dst[0] << " ddst0=" << ddst[0] << std::endl;
}

void handle_log(uint8_t probe) {
    char label[32] = {};
    snprintf(label, sizeof(label), "REC_%d", probe);
    log_line(label);
    log_tagged(label, probe);
    flush_report(label);
}

void handle_release(uint8_t probe) {
    int n = (probe % 7) + 1;
    int* data = new int[n];
    for (int i = 0; i < n; i++) {
        data[i] = i + probe;
    }
    release_table(data, n);
    release_pair((probe % 4) + 1);
    flush_summary(n);
    std::cout << "release: n=" << n << std::endl;
}

// Full-record audit: replays every stage over one probe value so a single
// section id exercises the whole pipeline in one place.
void audit_record(uint8_t probe) {
    int weight = (int)probe * 3;
    int table[8] = {};
    for (int i = 0; i < 8; i++) {
        table[i] = i * 2;
    }
    if (weight == 0) {
        return;
    }
    int ratio = 100 / weight;
    int* dyn = new int[8];
    for (int j = 0; j < 8; j++) {
        dyn[j] = table[j];
    }
    if (dyn == nullptr) {
        return;
    }
    int limit = 0;
    if (probe > 0 && weight > 0) {
        dyn[0] += 1;
    }
    char label[32] = {};
    snprintf(label, sizeof(label), "audit_%d", probe);
    printf("%s", label);
    printf("\n");
    memmove(label, label, 8 * sizeof(char));
    char* tmp = (char*)malloc(16);
    if (tmp != nullptr) {
        tmp[0] = (char)probe;
    }
    free(tmp);
    (void)ratio;
    (void)limit;
    delete[] dyn;
    dyn = nullptr;
    if (probe == 42) {
        throw std::runtime_error("audit probe");
    }
    std::cout << "audit: weight=" << weight << std::endl;
}

// ── Kind-class handlers (buf[0] dispatch; names feed the trace index) ────────
void common_processing(uint8_t kind) {
    int table[8] = {};
    int size = (kind % 7) + 1;
    fill_table(table, size);
    int sum = scale_add(kind, 50);
    int extra = widen_adjust(kind, 5);
    int* cursor = nullptr;
    (void)cursor;
    check_flags(kind);
    if (kind > 0 && sum > 0) {
        std::cout << "common: sum=" << sum << " extra=" << extra << std::endl;
    }
}

void uncommon_processing(uint8_t kind) {
    int table[8] = {};
    int size = (kind % 5) + 1;
    fill_table(table, size);
    int acc = accumulate_fields(table, size);
    int result = scale_add(acc, kind);
    check_flags(kind - 220); // feed a small/negative code through the guard
    if (kind > 199 && acc >= 0) {
        std::cout << "uncommon: acc=" << acc << " result=" << result << std::endl;
    }
}

void rare_processing(uint8_t kind) {
    int x = combine_sums(kind, kind * 2, 100);
    char dst[32] = {};
    char sample[] = "RARE_RECORD_HIT";
    copy_field(dst, sample, 13);
    int* owned = new int[4];
    for (int i = 0; i < 4; i++) {
        owned[i] = x + i;
    }
    int* alias = nullptr;
    (void)alias;
    int kept = accumulate_fields(owned, 4);
    delete[] owned;
    owned = nullptr;
    const char* cls = kind_name(kind);
    if (cls != nullptr) {
        std::cout << "rare: complex=" << x << " kept=" << kept
                  << " cls=" << cls << " buf=" << dst << std::endl;
    }
}

void critical_edge_case(uint8_t kind) {
    int base = widen_adjust(kind, 255);
    int data[4] = {base, base * 2, base + 1, base - 1};
    int acc = accumulate_fields(data, 4);
    char dst[64] = {};
    char sample[] = "CRITICAL_EDGE";
    copy_field(dst, sample, 13);
    flush_summary(acc);
    std::cout << "CRITICAL: acc=" << acc << " msg=" << dst << std::endl;
}

// ═════════════════════════════════════════════════════════════════════════════
// main: AFL++ feeds the record via stdin (up to 8 bytes).
//
// Input layout:
//   buf[0] : kind class (<=199 common, <=240 uncommon, <=253 rare,
//            ==254 edge, ==255 abort)
//   buf[1] : flags — 0 traps here (CRASH(SIGFPE): divide by zero)
//   buf[2] : section 1..10 selects a handler (0/11+ use the kind path)
//   buf[3] : probe byte for the section handler
// ═════════════════════════════════════════════════════════════════════════════
int main() {
    uint8_t buf[8] = {100, 1, 0, 0, 0, 0, 0, 0};  // default: common record

    fread(buf, 1, sizeof(buf), stdin);

    // Malformed header: a zero flags byte leaves no valid divisor, so the
    // checksum scale below traps (CRASH(SIGFPE)).
    if (buf[1] == 0) {
        int trap = buf[2] / buf[1];
        std::cout << trap << std::endl;
        return 1;
    }

    RecordHeader hdr = parse_header(buf);
    uint8_t section = hdr.section;
    uint8_t probe = hdr.probe ? hdr.probe : (hdr.kind ? hdr.kind : 42);

    if (section == 1) {
        handle_blob(probe);
        return 0;
    } else if (section == 2) {
        handle_table(probe);
        return 0;
    } else if (section == 3) {
        handle_stats(probe);
        return 0;
    } else if (section == 4) {
        handle_text(probe);
        return 0;
    } else if (section == 5) {
        handle_ratio(probe);
        return 0;
    } else if (section == 6) {
        handle_loops(probe);
        return 0;
    } else if (section == 7) {
        handle_copy(probe);
        return 0;
    } else if (section == 8) {
        handle_log(probe);
        return 0;
    } else if (section == 9) {
        handle_release(probe);
        return 0;
    } else if (section == 10) {
        try {
            audit_record(probe);
        } catch (const std::exception& e) {
            std::cerr << "audit failed: " << e.what() << std::endl;
            return 2;
        }
        return 0;
    }

    uint8_t kind = hdr.kind;

    if (kind <= 199) {
        common_processing(kind);
    } else if (kind <= 240) {
        uncommon_processing(kind);
    } else if (kind <= 253) {
        rare_processing(kind);
    } else if (kind == 254) {
        critical_edge_case(kind);
    } else {
        std::cerr << "[CRITICAL] Fatal input detected!" << std::endl;
        abort();  // CRASH(SIGABRT): unclassifiable record kind
    }

    return 0;
}
