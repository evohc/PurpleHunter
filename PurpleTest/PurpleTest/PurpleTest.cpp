#include <stdio.h>
#include <windows.h>
#include <iostream>

int main()
{
  const char *const  yara_test_string = "purple_hunter_clue";
    
  const auto address = VirtualAlloc(
    nullptr,
    1024,
    MEM_COMMIT | MEM_RESERVE,
    PAGE_EXECUTE_READWRITE);

  if (!address) {
    std::cerr << "VirtualAlloc failed with error " << GetLastError() << "." << std::endl;
    return EXIT_FAILURE;
  }
  
  sprintf_s(reinterpret_cast<char*>(address), 
    64,
    "Purple Hunter test string: [%s]",
    yara_test_string);
  
  MessageBox(0, L"PurpleHunterMessage", L"ph", MB_OK);

  VirtualFree(
    address,
    0,
    MEM_RELEASE);
  
  return ERROR_SUCCESS;
}