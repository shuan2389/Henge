// iOS has no Foundation/NSURLHandle.h: NSURLHandle is a macOS-only class, deprecated
// since 10.4. Some Xcode 27 iPhoneOS SDKs' Foundation/NSURL.h still import it, which
// makes every iOS compile fail with "file not found". Declaring the class here (this
// directory is on Henge's HEADER_SEARCH_PATHS) is enough for the import to resolve;
// nothing in Henge or on iOS ever uses NSURLHandle.
@class NSURLHandle;
