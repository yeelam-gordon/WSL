/*++

Copyright (c) Microsoft. All rights reserved.

Module Name:

    WslCoreFilesystem.cpp

Abstract:

    This file contains filesystem helper function definitions.

--*/

#include "precomp.h"
#include "WslCoreFilesystem.h"
#include "WslSecurity.h"
#include "helpers.hpp"

namespace {

std::pair<SECURITY_DESCRIPTOR, wsl::windows::common::security::unique_acl> CreateVhdSecurityDescriptor(_In_ PSID userSid)
{
    auto sd = wsl::windows::common::security::CreateSecurityDescriptor(userSid);

    // Administrator access preserves compatibility with older WSL versions that open VHDs as SYSTEM,
    // whose token includes the Administrators group.
    auto [administratorsSid, administratorsSidBuffer] =
        wsl::windows::common::security::CreateSid(SECURITY_NT_AUTHORITY, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS);

    EXPLICIT_ACCESS access[2]{};
    access[0].grfAccessMode = SET_ACCESS;
    access[0].grfAccessPermissions = FILE_ALL_ACCESS;
    access[0].grfInheritance = NO_INHERITANCE;
    BuildTrusteeWithSid(&access[0].Trustee, userSid);

    access[1].grfAccessMode = SET_ACCESS;
    access[1].grfAccessPermissions = FILE_ALL_ACCESS;
    access[1].grfInheritance = NO_INHERITANCE;
    BuildTrusteeWithSid(&access[1].Trustee, administratorsSid);

    wsl::windows::common::security::unique_acl acl;
    THROW_IF_WIN32_ERROR(SetEntriesInAcl(ARRAYSIZE(access), access, nullptr, &acl));
    THROW_IF_WIN32_BOOL_FALSE(SetSecurityDescriptorDacl(&sd, true, acl.get(), false));
    THROW_IF_WIN32_BOOL_FALSE(SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED));

    return {sd, std::move(acl)};
}

} // namespace

wil::unique_hfile wsl::core::filesystem::CreateFile(
    _In_ LPCWSTR fileName, _In_ DWORD desiredAccess, _In_ DWORD shareMode, _In_ DWORD creationDisposition, _In_ DWORD flagsAndAttributes, _In_ PSID userSid)
{
    auto sd = windows::common::security::CreateSecurityDescriptor(userSid);
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), &sd, false};
    wil::unique_hfile file{CreateFileW(fileName, desiredAccess, shareMode, &sa, creationDisposition, flagsAndAttributes, nullptr)};
    THROW_LAST_ERROR_IF(!file);

    return file;
}

wil::unique_hfile wsl::core::filesystem::CreateVhdFile(_In_ LPCWSTR target, _In_ PSID userSid)
{
    auto [sd, acl] = CreateVhdSecurityDescriptor(userSid);
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), &sd, false};
    wil::unique_hfile file{::CreateFileW(
        target, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    THROW_LAST_ERROR_IF(!file);

    return file;
}

wil::unique_hfile wsl::core::filesystem::CopyVhdWithSourceDacl(_In_ HANDLE source, _In_ LPCWSTR target, _In_ PSID userSid)
{
    FILE_BASIC_INFO basic{};
    THROW_IF_WIN32_BOOL_FALSE(GetFileInformationByHandleEx(source, FileBasicInfo, &basic, sizeof(basic)));
    THROW_WIN32_IF(ERROR_NOT_SUPPORTED, WI_IsAnyFlagSet(basic.FileAttributes, FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_REPARSE_POINT));
    PACL sourceDacl{};
    wil::unique_hlocal sourceDescriptor;
    THROW_IF_WIN32_ERROR(GetSecurityInfo(source, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &sourceDacl, nullptr, &sourceDescriptor));
    auto descriptor = windows::common::security::CreateSecurityDescriptor(userSid);
    THROW_IF_WIN32_BOOL_FALSE(SetSecurityDescriptorDacl(&descriptor, true, sourceDacl, false));
    // Keep the source's access rules without adding permissions inherited from the new parent.
    THROW_IF_WIN32_BOOL_FALSE(SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED));
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), &descriptor, false};
    wil::unique_hfile destination{
        ::CreateFileW(target, GENERIC_READ | GENERIC_WRITE | DELETE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
    THROW_LAST_ERROR_IF(!destination);
    auto cleanup = wil::scope_exit_log(WI_DIAGNOSTICS_INFO, [&]() { DeleteVhdCopy(destination.get()); });
    DWORD volumeFlags{};
    THROW_IF_WIN32_BOOL_FALSE(GetVolumeInformationByHandleW(destination.get(), nullptr, 0, nullptr, nullptr, &volumeFlags, nullptr, 0));
    THROW_WIN32_IF(ERROR_NOT_SUPPORTED, WI_IsFlagClear(volumeFlags, FILE_PERSISTENT_ACLS));
    FILE_BASIC_INFO destinationBasic{};
    THROW_IF_WIN32_BOOL_FALSE(GetFileInformationByHandleEx(destination.get(), FileBasicInfo, &destinationBasic, sizeof(destinationBasic)));
    THROW_WIN32_IF(ERROR_NOT_SUPPORTED, WI_IsFlagSet(destinationBasic.FileAttributes, FILE_ATTRIBUTE_ENCRYPTED));

    void* readContext{};
    void* writeContext{};
    auto releaseContexts = wil::scope_exit([&]() {
        DWORD ignored{};
        LOG_IF_WIN32_BOOL_FALSE(BackupRead(source, nullptr, 0, &ignored, TRUE, FALSE, &readContext));
        LOG_IF_WIN32_BOOL_FALSE(BackupWrite(destination.get(), nullptr, 0, &ignored, TRUE, FALSE, &writeContext));
    });

    DWORD returned{};
    if (WI_IsFlagSet(basic.FileAttributes, FILE_ATTRIBUTE_COMPRESSED))
    {
        USHORT compression = COMPRESSION_FORMAT_DEFAULT;
        LOG_IF_WIN32_BOOL_FALSE(DeviceIoControl(
            destination.get(), FSCTL_SET_COMPRESSION, &compression, sizeof(compression), nullptr, 0, &returned, nullptr));
    }

    std::vector<BYTE> buffer(_1MB);
    for (;;)
    {
        DWORD read{};
        THROW_IF_WIN32_BOOL_FALSE(BackupRead(source, buffer.data(), static_cast<DWORD>(buffer.size()), &read, FALSE, FALSE, &readContext));
        if (read == 0)
        {
            break;
        }

        DWORD written{};
        THROW_IF_WIN32_BOOL_FALSE(BackupWrite(destination.get(), buffer.data(), read, &written, FALSE, FALSE, &writeContext));
        THROW_WIN32_IF(ERROR_WRITE_FAULT, written != read);
    }

    THROW_IF_WIN32_BOOL_FALSE(BackupRead(source, nullptr, 0, &returned, TRUE, FALSE, &readContext));
    THROW_IF_WIN32_BOOL_FALSE(BackupWrite(destination.get(), nullptr, 0, &returned, TRUE, FALSE, &writeContext));
    releaseContexts.release();

    LARGE_INTEGER sourceSize{}, destinationSize{};
    THROW_IF_WIN32_BOOL_FALSE(GetFileSizeEx(source, &sourceSize));
    THROW_IF_WIN32_BOOL_FALSE(GetFileSizeEx(destination.get(), &destinationSize));
    THROW_WIN32_IF(ERROR_WRITE_FAULT, sourceSize.QuadPart != destinationSize.QuadPart);
    WI_ClearAllFlags(basic.FileAttributes, FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED);
    THROW_IF_WIN32_BOOL_FALSE(SetFileInformationByHandle(destination.get(), FileBasicInfo, &basic, sizeof(basic)));
    THROW_IF_WIN32_BOOL_FALSE(FlushFileBuffers(destination.get()));
    cleanup.release();
    return destination;
}

void wsl::core::filesystem::DeleteVhdCopy(_In_ HANDLE file)
{
    FILE_BASIC_INFO basic{};
    basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    LOG_IF_WIN32_BOOL_FALSE(SetFileInformationByHandle(file, FileBasicInfo, &basic, sizeof(basic)));
    FILE_DISPOSITION_INFO disposition{TRUE};
    THROW_IF_WIN32_BOOL_FALSE(SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof(disposition)));
}

void wsl::core::filesystem::CreateVhd(_In_ LPCWSTR target, _In_ ULONGLONG maximumSize, _In_ PSID userSid, _In_ BOOL sparse, _In_ BOOL fixed)
{
    THROW_HR_IF(
        E_INVALIDARG,
        !wsl::windows::common::string::IsPathComponentEqual(
            std::filesystem::path{target}.extension().native(), windows::common::wslutil::c_vhdxFileExtension));

    if (sparse)
    {
        EMIT_USER_WARNING(wsl::shared::Localization::MessageSparseVhdUnsafe());
    }

    VIRTUAL_STORAGE_TYPE storageType{};
    storageType.DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX;
    storageType.VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT;

    // Create a VHDX with the specified maximum size.
    //
    // N.B. The block size was chosen based on the best practices for Linux VHDs:
    //      https://docs.microsoft.com/en-us/windows-server/virtualization/hyper-v/best-practices-for-running-linux-on-hyper-v
    CREATE_VIRTUAL_DISK_PARAMETERS createVhdParameters{};
    createVhdParameters.Version = CREATE_VIRTUAL_DISK_VERSION_2;
    createVhdParameters.Version2.BlockSizeInBytes = _1MB;
    createVhdParameters.Version2.MaximumSize = maximumSize;

    CREATE_VIRTUAL_DISK_FLAG flags = CREATE_VIRTUAL_DISK_FLAG_SUPPORT_COMPRESSED_VOLUMES;
    WI_SetFlagIf(flags, CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION, fixed);
    if (sparse)
    {
        WI_SetAllFlags(flags, CREATE_VIRTUAL_DISK_FLAG_SPARSE_FILE | CREATE_VIRTUAL_DISK_FLAG_SUPPORT_SPARSE_FILES_ANY_FS);
    }

    // Explicitly set the owner of the file so the default is not used.
    //
    // N.B. This ensures that HcsGrantVmAccess is able to add the required ACL
    //      to the VHD because the operation is done while impersonating the user.
    auto [sd, acl] = CreateVhdSecurityDescriptor(userSid);

    wil::unique_hfile vhd{};
    auto result = HRESULT_FROM_WIN32(
        ::CreateVirtualDisk(&storageType, target, VIRTUAL_DISK_ACCESS_NONE, &sd, flags, 0, &createVhdParameters, nullptr, &vhd));
    if (FAILED(result))
    {
        THROW_HR_WITH_USER_ERROR(
            result, shared::Localization::MessageFailedToCreateDisk(target, windows::common::wslutil::GetErrorString(result)));
    }
}

wil::unique_handle wsl::core::filesystem::OpenVhd(_In_ LPCWSTR Path, _In_ VIRTUAL_DISK_ACCESS_MASK Mask)
{
    WI_ASSERT(wsl::windows::common::wslutil::IsVhdFile(std::filesystem::path{Path}));

    // N.B. Specifying unknown for device and vendor means the system will determine the type of VHD.
    VIRTUAL_STORAGE_TYPE storageType{};
    storageType.DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN;
    storageType.VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN;

    // Older Windows versions reject the encrypted-file support flag even for unencrypted VHDs.
    auto flags = OPEN_VIRTUAL_DISK_FLAG_NONE;
    const auto windowsVersion = windows::common::helpers::GetWindowsVersion();
    if (windowsVersion.BuildNumber >= windows::common::helpers::WindowsBuildNumbers::Nickel_23H2)
    {
        flags = OPEN_VIRTUAL_DISK_FLAG_SUPPORT_ENCRYPTED_FILES;
    }

    wil::unique_handle disk;
    THROW_IF_WIN32_ERROR(OpenVirtualDisk(&storageType, Path, Mask, flags, nullptr, &disk));

    return disk;
}

void wsl::core::filesystem::CompactVhd(_In_ LPCWSTR Path)
{
    auto diskHandle = OpenVhd(Path, VIRTUAL_DISK_ACCESS_GET_INFO | VIRTUAL_DISK_ACCESS_METAOPS);

    COMPACT_VIRTUAL_DISK_PARAMETERS compact{};
    compact.Version = COMPACT_VIRTUAL_DISK_VERSION_1;

    THROW_IF_WIN32_ERROR(CompactVirtualDisk(diskHandle.get(), COMPACT_VIRTUAL_DISK_FLAG_NONE, &compact, nullptr));
}

void wsl::core::filesystem::ResizeExistingVhd(_In_ HANDLE diskHandle, _In_ ULONGLONG maximumSize, _In_ RESIZE_VIRTUAL_DISK_FLAG resizeFlag)
{
    RESIZE_VIRTUAL_DISK_PARAMETERS resize{};
    resize.Version1.NewSize = maximumSize;
    resize.Version = RESIZE_VIRTUAL_DISK_VERSION_1;
    THROW_IF_WIN32_ERROR(ResizeVirtualDisk(diskHandle, resizeFlag, &resize, nullptr));
}

ULONGLONG wsl::core::filesystem::GetDiskSize(_In_ HANDLE diskHandle)
{
    GET_VIRTUAL_DISK_INFO virtualDiskInfo{};
    virtualDiskInfo.Version = GET_VIRTUAL_DISK_INFO_SIZE;
    ULONG size = sizeof(virtualDiskInfo);

    THROW_IF_WIN32_ERROR(GetVirtualDiskInformation(diskHandle, &size, &virtualDiskInfo, nullptr));

    return virtualDiskInfo.Size.VirtualSize;
}
