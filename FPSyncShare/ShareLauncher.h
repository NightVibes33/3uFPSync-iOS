#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Opens the containing app from a Share extension on iOS 27, where
/// NSExtensionContext.open / openURL: are blocked by SpringBoard.
/// Uses LSApplicationWorkspace's private openApplication API (same approach
/// as LiveContainer/HotBox's share extension launcher).
FOUNDATION_EXPORT BOOL FPOpenMainApp(NSURL *url);
NS_ASSUME_NONNULL_END
