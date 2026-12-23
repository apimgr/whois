//go:build windows
// +build windows

package update

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"github.com/apimgr/whois/src/common/constants"
	"github.com/apimgr/whois/src/svcmgr"
	"golang.org/x/sys/windows"
)

func setPrivateFileMode(file *os.File) error {
	return file.Chmod(0600)
}

func protectPendingRecord(path string) error {
	user, err := windows.Token(0).GetTokenUser()
	if err != nil {
		return fmt.Errorf("identify Windows update writer: %w", err)
	}
	userSID := user.User.Sid
	entries := []string{"(A;;FA;;;SY)", "(A;;FA;;;BA)"}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if !userSID.Equals(systemSID) && !userSID.Equals(adminSID) {
		entries = append(entries, "(A;;FA;;;"+userSID.String()+")")
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P" + strings.Join(entries, ""))
	if err != nil {
		return fmt.Errorf("build Windows update-record ACL: %w", err)
	}
	dacl, present, err := descriptor.DACL()
	if err != nil || !present || dacl == nil {
		return errors.New("Windows update-record ACL is missing")
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("protect Windows update record: %w", err)
	}
	return nil
}

func setServiceMarkerOwner(path string) error {
	manager, err := svcmgr.NewServiceManager(constants.InternalName, constants.InternalName+" service", "WHOIS lookup service")
	if err != nil {
		return fmt.Errorf("inspect Windows service for update marker: %w", err)
	}
	if !manager.IsInstalled() {
		return nil
	}
	serviceSID, _, _, err := windows.LookupSID("", "NT SERVICE\\"+constants.InternalName)
	if err != nil {
		return fmt.Errorf("resolve Windows service account: %w", err)
	}
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open update process token: %w", err)
	}
	defer func() { _ = token.Close() }()
	privilegeName, err := windows.UTF16PtrFromString("SeRestorePrivilege")
	if err != nil {
		return err
	}
	var privilege windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privilegeName, &privilege); err != nil {
		return fmt.Errorf("resolve Windows restore privilege: %w", err)
	}
	enabled := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges:     [1]windows.LUIDAndAttributes{{Luid: privilege, Attributes: windows.SE_PRIVILEGE_ENABLED}},
	}
	var previous windows.Tokenprivileges
	if err := windows.AdjustTokenPrivileges(token, false, &enabled, uint32(unsafe.Sizeof(previous)), &previous, nil); err != nil {
		return fmt.Errorf("enable Windows restore privilege: %w", err)
	}
	defer func() {
		_ = windows.AdjustTokenPrivileges(token, false, &previous, uint32(unsafe.Sizeof(previous)), nil, nil)
	}()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
		return fmt.Errorf("assign update marker to Windows service account: %w", err)
	}
	return nil
}

func setStagedBinaryMode(file *os.File) error {
	return file.Chmod(0700)
}

// syncDirectory needs no extra call because Windows replacement uses WRITE_THROUGH.
func syncDirectory(string) error {
	return nil
}

func replaceStagedFile(source, destination string) error {
	if info, err := os.Lstat(destination); err == nil {
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return errors.New("update destination is not a file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	sourcePath, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return fmt.Errorf("encode staged update path: %w", err)
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return fmt.Errorf("encode update destination path: %w", err)
	}
	if err := windows.MoveFileEx(sourcePath, destinationPath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("atomically replace update file: %w", err)
	}
	return nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return nil, err
	}
	var details windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &details); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if details.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("update artifact is not a regular file")
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("open update artifact handle")
	}
	return file, nil
}

func validatePendingFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("pending update record is not a regular file")
	}
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || descriptor == nil {
		return errors.New("cannot verify pending update record ACL")
	}
	dacl, present, err := descriptor.DACL()
	if err != nil || !present || dacl == nil || dacl.AceCount < 2 || dacl.AceCount > 3 {
		return errors.New("pending update record ACL is not restricted to administrators and SYSTEM")
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	seenSystem, seenAdmins := false, false
	seenAdditional := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("pending update record has an unexpected ACL entry")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask != 0x001F01FF {
			return errors.New("pending update record ACL has unexpected permissions")
		}
		switch {
		case sid.Equals(systemSID) && !seenSystem:
			seenSystem = true
		case sid.Equals(adminSID) && !seenAdmins:
			seenAdmins = true
		default:
			if seenAdditional || sid.IsWellKnown(windows.WinWorldSid) || sid.IsWellKnown(windows.WinAuthenticatedUserSid) || sid.IsWellKnown(windows.WinBuiltinUsersSid) || sid.IsWellKnown(windows.WinAnonymousSid) {
				return errors.New("pending update record ACL includes an unexpected principal")
			}
			seenAdditional = true
		}
	}
	if !seenSystem || !seenAdmins {
		return errors.New("pending update record ACL is missing SYSTEM or Administrators")
	}
	return nil
}

// OpenStagedBinary opens a regular staged file without following reparse points.
// Windows file ownership is enforced by the staging directory's inherited ACL.
func OpenStagedBinary(path string, _ uint32) (*os.File, error) {
	file, err := openRegularNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("open staged binary without following reparse points: %w", err)
	}
	return file, nil
}
