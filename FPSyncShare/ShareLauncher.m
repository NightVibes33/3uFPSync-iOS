#import "ShareLauncher.h"
#import <objc/message.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

BOOL FPOpenMainApp(NSURL *url) {
    @try {
        Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
        if (!workspaceClass) { return NO; }
        SEL defaultSel = sel_registerName("defaultWorkspace");
        if (!((id)workspaceClass).class || !class_getClassMethod(workspaceClass, defaultSel)) { return NO; }
        id workspace = ((id (*)(id, SEL))objc_msgSend)(workspaceClass, defaultSel);
        if (!workspace) { return NO; }

        BOOL success = NO;
        SEL openWithConfigSel = sel_registerName("openApplicationWithBundleIdentifier:usingConfiguration:completionHandler:");
        Class configClass = NSClassFromString(@"_LSOpenConfiguration");
        if (configClass && class_getClassMethod(configClass, @selector(alloc)) &&
            [workspace respondsToSelector:openWithConfigSel]) {
            id config = ((id (*)(id, SEL))objc_msgSend)(configClass, sel_registerName("alloc"));
            config = ((id (*)(id, SEL))objc_msgSend)(config, sel_registerName("init"));
            NSDictionary *options = @{ @"FBSOpenApplicationOptionKeyPayloadURL": url };
            SEL setOptionsSel = sel_registerName("setFrontBoardOptions:");
            if ([config respondsToSelector:setOptionsSel]) {
                ((void (*)(id, SEL, id))objc_msgSend)(config, setOptionsSel, options);
            } else {
                @try {
                    [config setValue:options forKey:@"frontBoardOptions"];
                } @catch (__unused NSException *e) {
                    config = nil;
                }
            }
            if (config) {
                dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
                __block BOOL opened = NO;
                void (^handler)(BOOL, NSError *) = ^(BOOL ok, NSError *error) {
                    opened = ok;
                    dispatch_semaphore_signal(semaphore);
                };
                ((void (*)(id, SEL, id, id, id))objc_msgSend)(
                    workspace, openWithConfigSel, @"com.sociart.fpsync", config, handler);
                dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
                success = opened;
            }
        }
        if (!success) {
            SEL openURLSel = sel_registerName("openURL:");
            if ([workspace respondsToSelector:openURLSel]) {
                success = ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace, openURLSel, url);
            }
        }
        return success;
    } @catch (__unused NSException *exception) {
        return NO;
    }
}
