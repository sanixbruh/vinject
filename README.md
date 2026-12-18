# vinject
A lightweight and easy-to-use DLL injector for Linux designed to inject .dll libraries into Windows (.exe) processes running under Wine or Proton.

Features

• Wine & Proton Support: Automatically detects the target WINEPREFIX and process environment.
• Simple & Fast: Minimalist interface / clean CLI for quick injection without unnecessary configuration.
• Reliable Injection Methods: Supports standard LoadLibrary injection (add others like Manual Mapping if applicable).
• Architecture Support: Works seamlessly with both 32-bit (x86) and 64-bit (x64) processes.

Installation & Build

bash
git clone https://github.com
cd vinject
# Add your build command here, e.g.:
make # or cargo build --release / cmake
Используйте код с осторожностью.

Usage

bash
./vinject --pid <PROCESS_PID> --dll /path/to/library.dll
Используйте код с осторожностью.
(Or describe GUI usage here if your app has a graphical interface)

Requirements

• Wine or Proton
• Build dependencies (list yours here, e.g., gcc, mingw-w64, rust, etc.)

Disclaimer

This tool is intended strictly for educational, debugging, modding, and research purposes. The author is not responsible for any misuse of this software or violations of third-party Terms of Service.
