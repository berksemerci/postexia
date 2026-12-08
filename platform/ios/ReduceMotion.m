// Reduce Motion for the app's own animations (src/motion.rs).

#import <UIKit/UIKit.h>

extern void postexa_reduce_motion_changed(void);

bool postexa_reduce_motion(void) {
    return UIAccessibilityIsReduceMotionEnabled();
}

void postexa_watch_reduce_motion(void) {
    [NSNotificationCenter.defaultCenter
        addObserverForName:UIAccessibilityReduceMotionStatusDidChangeNotification
                    object:nil
                     queue:NSOperationQueue.mainQueue
                usingBlock:^(NSNotification *notification) {
                    (void)notification;
                    postexa_reduce_motion_changed();
                }];
}
