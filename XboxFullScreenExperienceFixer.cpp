#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <gpedit.h>
#include <shlwapi.h>
#include <iostream>
#include <string>
#include <sstream>
#include <fstream>
#include <vector>
#include <algorithm>

// 链接必要的库
#pragma comment(lib, "gpedit.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")

// 定义 PhysPanelCS 的目录路径
#define PHYS_PANEL_CS_DIR L"C:\\Program Files\\8bit2qubit\\Xbox FullScreen Experience Tool"

// 函数：检查是否以管理员权限运行
BOOL IsRunAsAdmin() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;

    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        if (!CheckTokenMembership(NULL, adminGroup, &isAdmin)) {
            isAdmin = FALSE;
        }
        FreeSid(adminGroup);
    }

    return isAdmin;
}

// 函数：请求管理员权限
BOOL RequestAdminPrivileges() {
    wchar_t modulePath[MAX_PATH];
    GetModuleFileNameW(NULL, modulePath, MAX_PATH);

    SHELLEXECUTEINFOW shellExecuteInfo = { 0 };
    shellExecuteInfo.cbSize = sizeof(SHELLEXECUTEINFOW);
    shellExecuteInfo.lpVerb = L"runas";
    shellExecuteInfo.lpFile = modulePath;
    shellExecuteInfo.nShow = SW_NORMAL;

    return ShellExecuteExW(&shellExecuteInfo);
}

// 函数：使用组策略 API 设置注册表值
BOOL SetRegistryValueUsingGPO(IGroupPolicyObject* pGPO) {
    HKEY hKeyMachine = NULL;
    HRESULT hr;

    // 获取机器部分的注册表键
    hr = pGPO->GetRegistryKey(GPO_SECTION_MACHINE, &hKeyMachine);
    if (FAILED(hr)) {
        std::cerr << "无法获取机器注册表键. 错误: 0x" << std::hex << hr << std::endl;
        return FALSE;
    }

    if (hKeyMachine == NULL) {
        std::cerr << "获取的注册表键为空" << std::endl;
        return FALSE;
    }

    HKEY hKeyPolicies = NULL;
    HKEY hKeySystem = NULL;
    LONG result;
    DWORD value = 1;
    DWORD disposition;

    // 创建或打开 Policies 键
    result = RegCreateKeyExW(hKeyMachine,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies",
        0, NULL, 0, KEY_WRITE, NULL, &hKeyPolicies, &disposition);

    if (result != ERROR_SUCCESS) {
        std::cerr << "无法创建或打开 Policies 注册表键. 错误: " << result << std::endl;
        RegCloseKey(hKeyMachine);
        return FALSE;
    }

    // 创建或打开 System 键
    result = RegCreateKeyExW(hKeyPolicies,
        L"System",
        0, NULL, 0, KEY_WRITE, NULL, &hKeySystem, &disposition);

    if (result != ERROR_SUCCESS) {
        std::cerr << "无法创建或打开 System 注册表键. 错误: " << result << std::endl;
        RegCloseKey(hKeyPolicies);
        RegCloseKey(hKeyMachine);
        return FALSE;
    }

    // 设置 RunStartupScriptSync 值为 1
    result = RegSetValueExW(hKeySystem, L"RunStartupScriptSync", 0, REG_DWORD,
        (const BYTE*)&value, sizeof(value));

    RegCloseKey(hKeySystem);
    RegCloseKey(hKeyPolicies);
    RegCloseKey(hKeyMachine);

    if (result != ERROR_SUCCESS) {
        std::cerr << "无法设置注册表值. 错误: " << result << std::endl;
        return FALSE;
    }

    std::cout << "成功设置 RunStartupScriptSync 为 1。" << std::endl;
    return TRUE;
}

// 结构体：存储脚本信息
struct ScriptEntry {
    int index;
    std::wstring cmdLine;
    std::wstring parameters;
};

// 函数：解析 psscripts.ini 文件内容
BOOL ParsePSScriptsIni(const std::vector<std::wstring>& lines, std::vector<ScriptEntry>& scripts) {
    bool inStartupSection = false;

    for (const auto& line : lines) {
        // 移除首尾空白
        std::wstring trimmedLine = line;
        trimmedLine.erase(0, trimmedLine.find_first_not_of(L" \t\r\n"));
        trimmedLine.erase(trimmedLine.find_last_not_of(L" \t\r\n") + 1);

        if (trimmedLine.empty()) continue;

        // 检查是否进入 [Startup] 部分
        if (trimmedLine == L"[Startup]") {
            inStartupSection = true;
            continue;
        }
        // 检查是否离开 [Startup] 部分（遇到其他节）
        else if (trimmedLine.length() > 2 && trimmedLine[0] == L'[' && trimmedLine[trimmedLine.length() - 1] == L']') {
            inStartupSection = false;
            continue;
        }

        if (inStartupSection) {
            // 解析脚本行
            size_t equalsPos = trimmedLine.find(L'=');
            if (equalsPos != std::wstring::npos) {
                std::wstring key = trimmedLine.substr(0, equalsPos);
                std::wstring value = trimmedLine.substr(equalsPos + 1);

                // 检查是否是 CmdLine
                if (key.find(L"CmdLine") != std::wstring::npos) {
                    // 提取索引
                    size_t cmdLinePos = key.find(L"CmdLine");
                    if (cmdLinePos != std::wstring::npos) {
                        std::wstring indexStr = key.substr(0, cmdLinePos);
                        try {
                            int index = std::stoi(indexStr);
                            ScriptEntry entry;
                            entry.index = index;
                            entry.cmdLine = value;
                            scripts.push_back(entry);
                        }
                        catch (const std::exception&) {
                            // 索引解析失败，跳过
                        }
                    }
                }
                // 检查是否是 Parameters
                else if (key.find(L"Parameters") != std::wstring::npos) {
                    // 提取索引
                    size_t paramsPos = key.find(L"Parameters");
                    if (paramsPos != std::wstring::npos) {
                        std::wstring indexStr = key.substr(0, paramsPos);
                        try {
                            int index = std::stoi(indexStr);
                            // 查找对应的脚本条目并设置参数
                            for (auto& script : scripts) {
                                if (script.index == index) {
                                    script.parameters = value;
                                    break;
                                }
                            }
                        }
                        catch (const std::exception&) {
                            // 索引解析失败，跳过
                        }
                    }
                }
            }
        }
    }

    return true;
}

// 函数：生成 psscripts.ini 内容
std::wstring GeneratePSScriptsIniContent(const std::vector<ScriptEntry>& scripts) {
    std::wstring content = L"[Startup]\r\n";

    for (const auto& script : scripts) {
        content += std::to_wstring(script.index) + L"CmdLine=" + script.cmdLine + L"\r\n";
        content += std::to_wstring(script.index) + L"Parameters=" + script.parameters + L"\r\n";
    }

    return content;
}

// 函数：安全地修改 psscripts.ini 文件
BOOL SafelyModifyPSScriptsIni(const std::wstring& filePath, const std::wstring& scriptName) {
    // 读取现有文件内容
    std::vector<std::wstring> lines;
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        // 文件不存在，创建新文件
        std::vector<ScriptEntry> scripts;
        ScriptEntry newScript;
        newScript.index = 0;
        newScript.cmdLine = scriptName;
        newScript.parameters = L"";
        scripts.push_back(newScript);

        std::wstring content = GeneratePSScriptsIniContent(scripts);

        // 创建新文件
        HANDLE hNewFile = CreateFileW(filePath.c_str(), GENERIC_WRITE, 0, NULL,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hNewFile == INVALID_HANDLE_VALUE) {
            return FALSE;
        }

        // 写入 UTF-16 LE BOM
        const wchar_t BOM = 0xFEFF;
        DWORD bytesWritten;
        WriteFile(hNewFile, &BOM, sizeof(BOM), &bytesWritten, NULL);

        // 写入内容
        WriteFile(hNewFile, content.c_str(),
            static_cast<DWORD>(content.length() * sizeof(wchar_t)), &bytesWritten, NULL);

        CloseHandle(hNewFile);
        return TRUE;
    }

    // 读取文件内容
    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE) {
        CloseHandle(hFile);
        return FALSE;
    }

    std::vector<BYTE> buffer(fileSize);
    DWORD bytesRead;
    if (!ReadFile(hFile, buffer.data(), fileSize, &bytesRead, NULL)) {
        CloseHandle(hFile);
        return FALSE;
    }

    CloseHandle(hFile);

    // 将字节转换为宽字符串
    int wideCharCount = fileSize / sizeof(wchar_t);
    std::wstring fileContent(reinterpret_cast<wchar_t*>(buffer.data()), wideCharCount);

    // 分割为行
    size_t start = 0;
    size_t end = fileContent.find(L'\n');
    while (end != std::wstring::npos) {
        std::wstring line = fileContent.substr(start, end - start);
        // 移除回车符
        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }
        lines.push_back(line);
        start = end + 1;
        end = fileContent.find(L'\n', start);
    }

    // 添加最后一行
    if (start < fileContent.length()) {
        std::wstring line = fileContent.substr(start);
        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }

    // 解析脚本
    std::vector<ScriptEntry> scripts;
    if (!ParsePSScriptsIni(lines, scripts)) {
        return FALSE;
    }

    // 检查是否已存在我们的脚本
    bool scriptExists = false;
    for (const auto& script : scripts) {
        if (script.cmdLine == scriptName) {
            scriptExists = true;
            break;
        }
    }

    // 如果脚本不存在，添加到开头并重新编号
    if (!scriptExists) {
        // 将所有现有脚本索引+1
        for (auto& script : scripts) {
            script.index++;
        }

        // 添加新脚本到开头
        ScriptEntry newScript;
        newScript.index = 0;
        newScript.cmdLine = scriptName;
        newScript.parameters = L"";
        scripts.insert(scripts.begin(), newScript);

        // 按索引排序
        std::sort(scripts.begin(), scripts.end(),
            [](const ScriptEntry& a, const ScriptEntry& b) { return a.index < b.index; });

        // 生成新内容
        std::wstring newContent = GeneratePSScriptsIniContent(scripts);

        // 写入文件
        HANDLE hWriteFile = CreateFileW(filePath.c_str(), GENERIC_WRITE, 0, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hWriteFile == INVALID_HANDLE_VALUE) {
            return FALSE;
        }

        // 设置文件指针到开头
        SetFilePointer(hWriteFile, 0, NULL, FILE_BEGIN);

        // 写入 UTF-16 LE BOM
        const wchar_t BOM = 0xFEFF;
        DWORD bytesWritten;
        WriteFile(hWriteFile, &BOM, sizeof(BOM), &bytesWritten, NULL);

        // 写入内容
        WriteFile(hWriteFile, newContent.c_str(),
            static_cast<DWORD>(newContent.length() * sizeof(wchar_t)), &bytesWritten, NULL);

        // 截断文件（如果新内容比旧内容短）
        SetEndOfFile(hWriteFile);

        CloseHandle(hWriteFile);
    }

    return TRUE;
}

// 函数：执行 gpupdate /force 命令
BOOL RunGPUpdate() {
    STARTUPINFOW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);

    // 构建命令 - 使用完整路径以确保可靠性
    std::wstring command = L"%windir%\\System32\\gpupdate.exe /force";

    // 展开环境变量
    wchar_t expandedCommand[MAX_PATH];
    ExpandEnvironmentStringsW(command.c_str(), expandedCommand, MAX_PATH);

    std::wcout << L"执行命令: " << expandedCommand << std::endl;

    // 创建进程
    BOOL success = CreateProcessW(
        NULL,                   // 应用程序名（使用命令行）
        expandedCommand,        // 命令行
        NULL,                   // 进程安全属性
        NULL,                   // 线程安全属性
        FALSE,                  // 不继承句柄
        CREATE_NO_WINDOW,       // 创建标志 - 无窗口
        NULL,                   // 环境块
        NULL,                   // 当前目录
        &si,                    // 启动信息
        &pi                     // 进程信息
    );

    if (!success) {
        std::cerr << "创建 gpupdate 进程失败. 错误: " << GetLastError() << std::endl;
        return FALSE;
    }

    // 等待进程完成（最多等待2分钟）
    DWORD waitResult = WaitForSingleObject(pi.hProcess, 120000);

    if (waitResult == WAIT_TIMEOUT) {
        std::cerr << "gpupdate 进程超时，正在终止..." << std::endl;
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return FALSE;
    }

    // 获取退出代码
    DWORD exitCode;
    if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
        if (exitCode == 0) {
            std::cout << "gpupdate 成功完成。" << std::endl;
        } else {
            std::cout << "gpupdate 完成，退出代码: " << exitCode << std::endl;
        }
    }

    // 关闭句柄
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return (exitCode == 0);
}

// 替代方案：使用 system 命令（更简单但可见控制台窗口）
BOOL RunGPUpdateSimple() {
    std::cout << "正在执行 gpupdate /force..." << std::endl;

    // 使用 _wsystem 执行命令
    int result = _wsystem(L"%windir%\\System32\\gpupdate.exe /force");

    if (result == 0) {
        std::cout << "gpupdate 成功完成。" << std::endl;
        return TRUE;
    } else {
        std::cerr << "gpupdate 执行失败，返回代码: " << result << std::endl;
        return FALSE;
    }
}

// 修改注册表配置全屏体验，等价于在系统设置中设置 Xbox 为 FSE 主应用、打开登录时自动进入 FSE 的开关
BOOL ConfigureFullScreenExperience() {
    HKEY hKeyGamingConfig = NULL;
    LONG result;
    DWORD disposition;

    // 创建或打开 GamingConfiguration 键
    result = RegCreateKeyExW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\GamingConfiguration",
        0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hKeyGamingConfig, &disposition);

    if (result != ERROR_SUCCESS) {
        std::cerr << "无法创建或打开 GamingConfiguration 注册表键. 错误: " << result << std::endl;
        return FALSE;
    }

    // 设置 GamingHomeApp 值
    const wchar_t* gamingHomeAppValue = L"Microsoft.GamingApp_8wekyb3d8bbwe!Microsoft.Xbox.App";
    DWORD valueType = REG_SZ;
    DWORD valueSize = (wcslen(gamingHomeAppValue) + 1) * sizeof(wchar_t);

    // 检查是否已存在该值
    DWORD existingType;
    wchar_t existingValue[256];
    DWORD existingSize = sizeof(existingValue);

    result = RegQueryValueExW(hKeyGamingConfig, L"GamingHomeApp", NULL, &existingType,
        (LPBYTE)existingValue, &existingSize);

    if (result == ERROR_FILE_NOT_FOUND) {
        // 值不存在，创建新值
        result = RegSetValueExW(hKeyGamingConfig, L"GamingHomeApp", 0, REG_SZ,
            (const BYTE*)gamingHomeAppValue, valueSize);
        if (result != ERROR_SUCCESS) {
            std::cerr << "无法设置 GamingHomeApp 注册表值. 错误: " << result << std::endl;
            RegCloseKey(hKeyGamingConfig);
            return FALSE;
        }
    }
    else if (result == ERROR_SUCCESS) {
        // 值存在，检查是否需要更新
        if (existingType == REG_SZ && wcscmp(existingValue, gamingHomeAppValue) != 0) {
            result = RegSetValueExW(hKeyGamingConfig, L"GamingHomeApp", 0, REG_SZ,
                (const BYTE*)gamingHomeAppValue, valueSize);
            if (result != ERROR_SUCCESS) {
                std::cerr << "无法更新 GamingHomeApp 注册表值. 错误: " << result << std::endl;
                RegCloseKey(hKeyGamingConfig);
                return FALSE;
            }
        }
    }
    else {
        std::cerr << "无法查询 GamingHomeApp 注册表值. 错误: " << result << std::endl;
        RegCloseKey(hKeyGamingConfig);
        return FALSE;
    }

    // 设置 StartupToGamingHome 值
    DWORD startupValue = 1;

    // 检查是否已存在该值
    DWORD existingStartupValue;
    DWORD existingStartupSize = sizeof(existingStartupValue);

    result = RegQueryValueExW(hKeyGamingConfig, L"StartupToGamingHome", NULL, &existingType,
        (LPBYTE)&existingStartupValue, &existingStartupSize);

    if (result == ERROR_FILE_NOT_FOUND) {
        // 值不存在，创建新值
        result = RegSetValueExW(hKeyGamingConfig, L"StartupToGamingHome", 0, REG_DWORD,
            (const BYTE*)&startupValue, sizeof(startupValue));
        if (result != ERROR_SUCCESS) {
            std::cerr << "无法设置 StartupToGamingHome 注册表值. 错误: " << result << std::endl;
            RegCloseKey(hKeyGamingConfig);
            return FALSE;
        }
    }
    else if (result == ERROR_SUCCESS) {
        // 值存在，检查是否需要更新
        if (existingType == REG_DWORD && existingStartupValue == 0) {
            result = RegSetValueExW(hKeyGamingConfig, L"StartupToGamingHome", 0, REG_DWORD,
                (const BYTE*)&startupValue, sizeof(startupValue));
            if (result != ERROR_SUCCESS) {
                std::cerr << "无法更新 StartupToGamingHome 注册表值. 错误: " << result << std::endl;
                RegCloseKey(hKeyGamingConfig);
                return FALSE;
            }
        }
    }
    else {
        std::cerr << "无法查询 StartupToGamingHome 注册表值. 错误: " << result << std::endl;
        RegCloseKey(hKeyGamingConfig);
        return FALSE;
    }

    RegCloseKey(hKeyGamingConfig);
    std::cout << "成功配置全屏体验设置。" << std::endl;
    return TRUE;
}

int main() {
    // 检查是否以管理员权限运行
    if (!IsRunAsAdmin()) {
        std::cout << "程序需要管理员权限。正在请求提升权限..." << std::endl;
        if (RequestAdminPrivileges()) {
            std::cout << "请在新窗口中以管理员身份运行程序。" << std::endl;
            return 0;
        }
        else {
            std::cout << "无法获取管理员权限。请右键点击程序，选择'以管理员身份运行'。" << std::endl;
            return -1;
        }
    }

    HRESULT hr = S_OK;
    IGroupPolicyObject* pGPO = nullptr;

    // 1. 初始化 COM 库
    hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) {
        std::cerr << "CoInitializeEx 失败. 错误: 0x" << std::hex << hr << std::endl;
        return -1;
    }

    // 2. 创建组策略对象
    hr = CoCreateInstance(CLSID_GroupPolicyObject, NULL, CLSCTX_INPROC_SERVER,
        IID_IGroupPolicyObject, (LPVOID*)&pGPO);
    if (FAILED(hr)) {
        std::cerr << "CoCreateInstance 失败. 错误: 0x" << std::hex << hr << std::endl;
        CoUninitialize();
        return -1;
    }

    // 3. 打开本地计算机的组策略对象
    hr = pGPO->OpenLocalMachineGPO(GPO_OPEN_LOAD_REGISTRY);
    if (FAILED(hr)) {
        std::cerr << "OpenLocalMachineGPO 失败. 错误: 0x" << std::hex << hr << std::endl;
        pGPO->Release();
        CoUninitialize();
        return -1;
    }

    // 4. 获取组策略的机器脚本路径
    WCHAR gptPath[MAX_PATH];
    hr = pGPO->GetFileSysPath(GPO_SECTION_MACHINE, gptPath, MAX_PATH);
    if (FAILED(hr)) {
        std::cerr << "GetFileSysPath 失败. 错误: 0x" << std::hex << hr << std::endl;
        pGPO->Release();
        CoUninitialize();
        return -1;
    }

    std::wcout << L"组策略路径: " << gptPath << std::endl;

    // 构建 Machine\Scripts\Startup 完整路径
    WCHAR scriptsStartupPath[MAX_PATH];
    PathCombineW(scriptsStartupPath, gptPath, L"Scripts\\Startup");

    // 构建 psscripts.ini 的完整路径 (位于 Machine\Scripts 下)
    WCHAR psscriptsIniPath[MAX_PATH];
    PathCombineW(psscriptsIniPath, gptPath, L"Scripts\\psscripts.ini");

    // 5. 确保 Startup 目录存在
    if (!CreateDirectoryW(scriptsStartupPath, NULL)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            std::cerr << "创建 Startup 目录失败. 错误: " << GetLastError() << std::endl;
            pGPO->Release();
            CoUninitialize();
            return -1;
        }
    }

    // 6. 创建 PowerShell 脚本文件
    WCHAR scriptPath[MAX_PATH];
    PathCombineW(scriptPath, scriptsStartupPath, L"[AutoGenerated]SetDeviceFormAndPanelDimensions.ps1");

    // 创建 PowerShell 脚本内容
    std::wstring scriptContent = L"$deviceFormRegKey = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\OEM' -Name 'DeviceForm'\n";
    scriptContent += L"if ($null -eq $deviceFormRegKey) {\n";
    scriptContent += L" $deviceFormPropertySplat = @{\n";
    scriptContent += L"  Path = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\OEM'\n";
    scriptContent += L"  Name = 'DeviceForm'\n";
    scriptContent += L"  PropertyType = 'DWord'\n";
    scriptContent += L"  Value = 46\n";
    scriptContent += L" }\n";
    scriptContent += L" New-ItemProperty @deviceFormPropertySplat\n";
    scriptContent += L"}\n";
    scriptContent += L"elseif ($deviceFormRegKey.DeviceForm -ne 46) {\n";
    scriptContent += L" Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\OEM' -Name 'DeviceForm' -Value 46\n";
    scriptContent += L"}\n";
    scriptContent += L"Start-Process -FilePath \"PhysPanelCS.exe\" -WorkingDirectory \"";
    scriptContent += PHYS_PANEL_CS_DIR;
    scriptContent += L"\" -ArgumentList \"set\",\"155\",\"87\"\n";

    // 写入 PowerShell 脚本文件（UTF-8 编码）
    HANDLE hScriptFile = CreateFileW(scriptPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hScriptFile == INVALID_HANDLE_VALUE) {
        std::cerr << "创建 PowerShell 脚本失败. 错误: " << GetLastError() << std::endl;
        pGPO->Release();
        CoUninitialize();
        return -1;
    }

    // 将宽字符串转换为 UTF-8 以便 PowerShell 正确读取
    int utf8Size = WideCharToMultiByte(CP_UTF8, 0, scriptContent.c_str(), -1, NULL, 0, NULL, NULL);
    char* utf8Content = new char[utf8Size];
    WideCharToMultiByte(CP_UTF8, 0, scriptContent.c_str(), -1, utf8Content, utf8Size, NULL, NULL);

    DWORD bytesWritten;
    WriteFile(hScriptFile, utf8Content, utf8Size - 1, &bytesWritten, NULL);
    delete[] utf8Content;
    CloseHandle(hScriptFile);

    std::cout << "PowerShell 脚本已创建。" << std::endl;

    // 7. 安全地修改 psscripts.ini 文件
    if (!SafelyModifyPSScriptsIni(psscriptsIniPath, L"[AutoGenerated]SetDeviceFormAndPanelDimensions.ps1")) {
        std::cerr << "修改 psscripts.ini 失败. 错误: " << GetLastError() << std::endl;
        // 注意：这里不退出，因为脚本文件已创建，只是配置可能不完整
    }
    else {
        std::cout << "psscripts.ini 文件已更新。" << std::endl;
    }

    // 8. 使用组策略 API 设置注册表值
    if (!SetRegistryValueUsingGPO(pGPO)) {
        std::cerr << "警告: 无法设置 RunStartupScriptSync 注册表值。" << std::endl;
    }

    // 9. 自动配置全屏体验，以便重启后直接进入 FSE
    if (!ConfigureFullScreenExperience()) {
        std::cerr << "警告: 无法配置全屏体验设置。" << std::endl;
    }

    // 10. 保存组策略更改
    GUID extGuid = REGISTRY_EXTENSION_GUID;
    GUID appGuid = { 0x3d271cfc, 0x2bc6, 0x4ac2, { 0xb6, 0x33, 0x3b, 0xdf, 0xf5, 0xbd, 0xab, 0x2a } };

    hr = pGPO->Save(TRUE, TRUE, &extGuid, &appGuid);
    if (FAILED(hr)) {
        std::cerr << "保存 GPO 失败. 错误: 0x" << std::hex << hr << std::endl;
        pGPO->Release();
        CoUninitialize();
        return -1;
    }

    std::cout << "成功将 [AutoGenerated]SetDeviceFormAndPanelDimensions.ps1 设置为计算机启动脚本。" << std::endl;
    std::wcout << L"PhysPanelCS 目录: " << PHYS_PANEL_CS_DIR << std::endl;

    // 10. 执行 gpupdate /force 来立即应用组策略
    std::cout << "正在强制更新组策略..." << std::endl;
    if (!RunGPUpdate()) {
        std::cerr << "警告: gpupdate 执行失败，组策略更改可能未立即生效。" << std::endl;
        std::cout << "请手动运行 'gpupdate /force' 或重启计算机以使更改生效。" << std::endl;
    } else {
        std::cout << "组策略已成功更新。" << std::endl;
    }

    // 11. 清理资源
    pGPO->Release();
    CoUninitialize();

    std::cout << std::endl << "请重启设备以使更改生效。按任意键继续..." << std::endl << std::endl;
    system("pause");

    return 0;
}