//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <unistd.h>
#include <stdlib.h>

static int rootPeer(int fd) {
 uid_t uid; gid_t gid;
 return getpeereid(fd, &uid, &gid)==0 && uid==0;
}

static OSStatus item(int op, const char *service, const void *data, long len, CFDataRef *result) {
 CFStringRef name=CFStringCreateWithCString(NULL,service,kCFStringEncodingUTF8);
 CFMutableDictionaryRef q=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
 CFDictionarySetValue(q,kSecClass,kSecClassGenericPassword);
 CFDictionarySetValue(q,kSecAttrService,name);
 CFDictionarySetValue(q,kSecAttrAccount,CFSTR("default"));
 CFRelease(name);
 OSStatus rc=errSecParam;
 if(op==0){
  CFDictionarySetValue(q,kSecReturnData,kCFBooleanTrue);
  rc=SecItemCopyMatching(q,(CFTypeRef*)result);
 }else if(op==1){
  CFDataRef secret=CFDataCreate(NULL,data,len);
  CFMutableDictionaryRef changes=CFDictionaryCreateMutableCopy(NULL,0,q);
  CFDictionarySetValue(changes,kSecValueData,secret);
  CFDictionarySetValue(changes,kSecAttrLabel,CFSTR("CSQ Mac VPN"));
  rc=SecItemAdd(changes,NULL);
  if(rc==errSecDuplicateItem){
   CFDictionaryRemoveAllValues(changes);
   CFDictionarySetValue(changes,kSecValueData,secret);
   rc=SecItemUpdate(q,changes);
  }
  CFRelease(changes); CFRelease(secret);
 }else if(op==2){rc=SecItemDelete(q);}
 CFRelease(q);
 return rc;
}
*/
import "C"
import (
	"fmt"
	"unsafe"
)

func privilegedPeer(fd int) bool { return C.rootPeer(C.int(fd)) != 0 }
func keyItem(service string, op int, data []byte) ([]byte, error) {
	name := C.CString(service)
	defer C.free(unsafe.Pointer(name))
	var result C.CFDataRef
	rc := C.item(C.int(op), name, unsafe.Pointer(unsafe.SliceData(data)), C.long(len(data)), &result)
	if rc == C.errSecItemNotFound && op != 1 {
		return nil, nil
	}
	if rc != 0 {
		return nil, fmt.Errorf("Keychain error %d", rc)
	}
	if op != 0 {
		return nil, nil
	}
	defer C.CFRelease(C.CFTypeRef(result))
	return C.GoBytes(unsafe.Pointer(C.CFDataGetBytePtr(result)), C.int(C.CFDataGetLength(result))), nil
}
