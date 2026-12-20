#import "ShareLauncher.h"
#import <objc/message.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

BOOL FPOpenMainApp(NSURL *url) {
    Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
    if (!workspaceClass) { return NO; }
    id workspace = ((id (*)(id, SEL))objc_msgSend)(workspaceClass, sel_registerName("defaultWorkspace"));
    if (!workspace) { return NO; }

    __block BOOL success = NO;
    Class configClass = NSClassFromString(@"_LSOpenConfiguration");
    if (configClass) {
        id config = ((id (*)(id, SEL))objc_msgSend)(configClass, sel_registerName("alloc"));
        config = ((id (*)(id, SEL))objc_msgSend)(config, sel_registerName("init"));
        NSDictionary *options = @{ @"FBSOpenApplicationOptionKeyPayloadURL": url };
        ((void (*)(id, SEL, id))objc_msgSend)(config, sel_registerName("setFrontBoardOptions:"), options);

        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        void (^handler)(BOOL, NSError *) = ^(BOOL ok, NSError *error) {
            success = ok;
            dispatch_semaphore_signal(semaphore);
        };
        ((void (*)(id, SEL, id, id, id))objc_msgSend)(
            workspace,
            sel_registerName("openApplicationWithBundleIdentifier:usingConfiguration:completionHandler:"),
            @"com.sociart.fpsync", config, handler);
        dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
    }
    if (!success) {
        success = ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace, sel_registerName("openURL:"), url);
    }
    return success;
}
