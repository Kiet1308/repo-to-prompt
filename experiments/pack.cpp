// Experiment: snapshot committed regular blobs from a local Git revision.
// Shares the released formatter; rejects special tree entries in this benchmark.
#define main filesystem_entry
#define wmain filesystem_wentry
#include "../main.cpp"
#undef wmain
#undef main
#include <git2.h>

struct BlobEntry {
    std::string path;
    git_oid id;
};

static int visit(const char* parent, const git_tree_entry* entry, void* payload) {
    auto mode = git_tree_entry_filemode(entry);
    if (mode == GIT_FILEMODE_TREE) return 0;
    if (mode != GIT_FILEMODE_BLOB && mode != GIT_FILEMODE_BLOB_EXECUTABLE) return -1;
    auto& entries = *static_cast<std::vector<BlobEntry>*>(payload);
    std::string path = std::string(parent) + git_tree_entry_name(entry);
    entries.push_back({std::move(path), *git_tree_entry_id(entry)});
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 5 || std::wcscmp(argv[1], L"-r") || std::wcscmp(argv[3], L"-o")) return 2;
    wchar_t root[32768];
    DWORD len = GetFullPathNameW(argv[2], 32768, root, nullptr);
    if (!len || len >= 32768) return 1;
    auto root8 = wstring_to_utf8(root, len);
    init_tables();
    git_libgit2_init();
    git_repository* repo = nullptr;
    git_object* obj = nullptr;
    std::vector<BlobEntry> entries;
    if (git_repository_open(&repo, root8.c_str()) ||
        git_revparse_single(&obj, repo, "HEAD^{tree}") ||
        git_tree_walk(reinterpret_cast<git_tree*>(obj), GIT_TREEWALK_PRE, visit, &entries)) return 1;
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {return a.path < b.path;});
    std::vector<FileEntry> files(entries.size());
    for (size_t i = 0; i < files.size(); ++i) {
        files[i].rel_path = entries[i].path.c_str();
        files[i].rel_len = static_cast<uint32_t>(entries[i].path.size());
    }
    HANDLE out = CreateFileW(argv[4], GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) return 1;
    std::string buffer = build_repo_header(root, files, FILE_LIST_AUTO);
    constexpr size_t slab = 1024 * 1024;
    buffer.reserve(std::max(buffer.size(), slab + 65536));
    auto flush = [&]() {
        if (!write_all(out, buffer.data(), buffer.size())) return false;
        buffer.clear();
        return true;
    };
    for (size_t i = 0; i < entries.size(); ++i) {
        git_blob* blob = nullptr;
        if (git_blob_lookup(&blob, repo, &entries[i].id)) return 1;
        const char* body = static_cast<const char*>(git_blob_rawcontent(blob));
        size_t size = static_cast<size_t>(git_blob_rawsize(blob));
        auto& f = files[i];
        f.size = size;
        size_t offset = buffer.size();
        const char* lang = detect_lang_from_path(f.rel_path, f.rel_len);
        if (is_known_binary(f.rel_path, f.rel_len) || (size && has_null_byte(body, std::min(size, PROBE_BYTES)))) {
            buffer.resize(offset + f.rel_len + 100);
            buffer.resize(offset + append_placeholder(buffer.data() + offset, f, SLOT_BINARY));
        } else {
            buffer.resize(offset + f.rel_len + std::strlen(lang) + size + 100);
            auto* dst = buffer.data() + offset;
            auto prefix = append_file_prefix(dst, f, lang);
            if (size) std::memcpy(dst + prefix, body, size);
            buffer.resize(offset + finish_text(dst, prefix + size));
        }
        git_blob_free(blob);
        if (buffer.size() >= slab && !flush()) return 1;
    }
    if (!flush() || !CloseHandle(out)) return 1;
    git_object_free(obj);
    git_repository_free(repo);
    git_libgit2_shutdown();
    return 0;
}
