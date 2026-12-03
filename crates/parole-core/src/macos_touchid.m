#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <dispatch/dispatch.h>

// Returns:
//   1 = Approved by user via TouchID / Apple Watch / Device Passcode
//   0 = Denied / Cancelled by user
//  -1 = Biometrics / LocalAuthentication unavailable in current session
int parole_touchid_authenticate(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        context.localizedFallbackTitle = @"Use Passcode";
        NSError *error = nil;
        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"authorize agent action";

        LAPolicy policy = LAPolicyDeviceOwnerAuthenticationWithBiometrics;
        // Policy 4 is LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch on macOS 10.15+
        if (@available(macOS 10.15, *)) {
            if ([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch error:&error]) {
                policy = LAPolicyDeviceOwnerAuthenticationWithBiometricsOrWatch;
            } else if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error]) {
                if ([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&error]) {
                    policy = LAPolicyDeviceOwnerAuthentication;
                } else {
                    return -1;
                }
            }
        } else if (![context canEvaluatePolicy:policy error:&error]) {
            return -1;
        }

        __block int outcome = 0;
        dispatch_semaphore_t sema = dispatch_semaphore_create(0);
        [context evaluatePolicy:policy
                localizedReason:reason
                          reply:^(BOOL success, NSError * _Nullable evalError) {
            (void)evalError;
            outcome = success ? 1 : 0;
            dispatch_semaphore_signal(sema);
        }];

        // 90-second timeout so a hung prompt never wedges the broker forever
        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, 90LL * NSEC_PER_SEC);
        if (dispatch_semaphore_wait(sema, timeout) != 0) {
            [context invalidate];
            return 0;
        }
        return outcome;
    }
}
