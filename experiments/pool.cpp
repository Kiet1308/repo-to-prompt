// A one-shot prestarted scanner. The request names the directory only after READY.
#define main unneeded_main
#define wmain normal_wmain
#include "../main.cpp"
#undef wmain
#undef main

int wmain(int argc, wchar_t** argv) {
    if (argc != 2 || std::wcscmp(argv[1], L"--standby"))
        return normal_wmain(argc, argv);
    init_tables();
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!write_all(output, "READY\n", 6)) return 2;
    uint32_t lengths[2]{};
    if (!read_exact(input, reinterpret_cast<char*>(lengths), sizeof(lengths)) ||
        !lengths[0] || !lengths[1] || lengths[0] >= 32768 || lengths[1] >= 32768) return 2;
    std::wstring root(lengths[0], L'\0'), target(lengths[1], L'\0');
    if (!read_exact(input, reinterpret_cast<char*>(root.data()), root.size() * sizeof(wchar_t)) ||
        !read_exact(input, reinterpret_cast<char*>(target.data()), target.size() * sizeof(wchar_t)) ||
        root.find(L'\0') != std::wstring::npos || target.find(L'\0') != std::wstring::npos) return 2;
    wchar_t root_option[] = L"-r", output_option[] = L"-o";
    wchar_t* request[] = {argv[0], root_option, root.data(), output_option, target.data(), nullptr};
    return normal_wmain(5, request);
}
