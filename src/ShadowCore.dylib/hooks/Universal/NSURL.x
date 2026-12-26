#import "UniversalHooks.h"
#import "../../policy/PathPolicy.h"

static BOOL _shdw_urlPathHidden(NSString* path) {
    if(!path) return NO;
    if(SHDWAdapterPathIsHidden(path)) return YES;
    const char* c = [path UTF8String];
    if(c && shdw_path_is_external_hidden(c)) return YES;
    return NO;
}

static BOOL _shdw_urlHidden(NSURL* url) {
    if(!url || ![url isFileURL]) return NO;
    if(_shdw_urlPathHidden([url path])) return YES;
    return NO;
}

// Classify a RESULT URL after %orig. Plain file URLs classify directly;
// file-reference URLs do not — Core.m resolves them through -filePathURL,
// whose hook returns nil for a restricted reference, so a reference that
// resolves to nil (or to a restricted path) is itself restricted. An
// allowed alias resolving to /var/jb must not be returned.
static BOOL _shdw_resultURLRestrictedWithOptions(NSURL* result, NSDictionary* options) {
    if(!result) {
        return NO;
    }

    if(_shdw_urlHidden(result)) {
        return YES;
    }

    if([_shadow isURLRestricted:result options:options]) {
        return YES;
    }

    if([result isFileReferenceURL]) {
        NSURL* resolved = [result filePathURL];

        if(!resolved || _shdw_urlHidden(resolved) || [_shadow isURLRestricted:resolved options:options]) {
            return YES;
        }
    }

    return NO;
}

static BOOL _shdw_resultURLRestricted(NSURL* result) {
    return _shdw_resultURLRestrictedWithOptions(result, nil);
}

static CFDataRef (*shdw_original_CFURLCreateBookmarkData)(CFAllocatorRef, CFURLRef, CFURLBookmarkCreationOptions, CFArrayRef, CFURLRef, CFErrorRef*);

static CFDataRef shdw_CFURLCreateBookmarkData(CFAllocatorRef allocator, CFURLRef url, CFURLBookmarkCreationOptions options, CFArrayRef keys, CFURLRef relativeURL, CFErrorRef* error) {
    BOOL ext = isCallerExternal();
    if(ext) {
        @autoreleasepool {
            NSURL* target = (__bridge NSURL*)url;
            if(_shdw_resultURLRestricted(target)) {
                if(error) {
                    *error = (__bridge_retained CFErrorRef)[Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[target path] url:target];
                }
                return NULL;
            }
        }
    }
    return shdw_original_CFURLCreateBookmarkData(allocator, url, options, keys, relativeURL, error);
}

void* shdw_sym_policy_lookup_cfbookmark(const char* name) {
    return shdw_original_CFURLCreateBookmarkData && strcmp(name, "CFURLCreateBookmarkData") == 0
        ? (void*)shdw_CFURLCreateBookmarkData : NULL;
}

static Boolean (*shdw_original_CFURLResourceIsReachable)(CFURLRef, CFErrorRef*);

static Boolean shdw_CFURLResourceIsReachable(CFURLRef url, CFErrorRef* error) {
    BOOL ext = isCallerExternal();
    if(ext) {
        @autoreleasepool {
            NSURL* target = (__bridge NSURL*)url;
            if([target isFileURL] && _shdw_resultURLRestricted(target)) {
                if(error) {
                    *error = (__bridge_retained CFErrorRef)[Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[target path] url:target];
                }
                return false;
            }
        }
    }
    return shdw_original_CFURLResourceIsReachable ? shdw_original_CFURLResourceIsReachable(url, error) : false;
}

void* shdw_sym_policy_lookup_cfreachable(const char* name) {
    return shdw_original_CFURLResourceIsReachable && strcmp(name, "CFURLResourceIsReachable") == 0
        ? (void*)shdw_CFURLResourceIsReachable : NULL;
}

%group shadowhook_NSURL
%hook NSURL
- (NSData *)bookmarkDataWithOptions:(NSURLBookmarkCreationOptions)options includingResourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys relativeToURL:(NSURL *)relativeURL error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }
        return nil;
    }
    return %orig;
}

- (BOOL)checkResourceIsReachableAndReturnError:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return NO;
    }

    return %orig;
}

- (BOOL)checkPromisedItemIsReachableAndReturnError:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return NO;
    }

    return %orig;
}

- (BOOL)getPromisedItemResourceValue:(id  _Nullable *)value forKey:(NSURLResourceKey)key error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(value) {
            *value = nil;
        }

        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return NO;
    }

    return %orig;
}

- (NSDictionary<NSURLResourceKey, id> *)promisedItemResourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return nil;
    }

    return %orig;
}

- (NSURL *)fileReferenceURL __attribute__((annotate("hookkit:allow_inherited"))) {
    NSURL* result = %orig;

    if(isCallerExternal() && _shdw_resultURLRestricted(result)) {
        return nil;
    }

    return result;
}

- (NSURL *)filePathURL __attribute__((annotate("hookkit:allow_inherited"))) {
    NSURL* result = %orig;

    if(isCallerExternal() && _shdw_resultURLRestricted(result)) {
        return nil;
    }

    return result;
}

- (NSURL *)URLByResolvingSymlinksInPath __attribute__((annotate("hookkit:allow_inherited"))) {
    NSURL* result = %orig;

    if(isCallerExternal() && _shdw_resultURLRestricted(result)) {
        // Stock shape for a path that does not resolve on a stock device:
        // the receiver, lexically standardized, with no symlink resolution
        // (resolving a restricted path is what leaks the preboot/jbroot
        // target). Matches -[NSString stringByResolvingSymlinksInPath].
        return [self URLByStandardizingPath];
    }

    return result;
}

+ (NSData *)bookmarkDataWithContentsOfURL:(NSURL *)bookmarkFileURL error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && [_shadow isURLRestricted:bookmarkFileURL]) {
        if(error) {
            *error = [Shadow fileNoSuchFileErrorForURL:bookmarkFileURL];
        }

        return nil;
    }

    return %orig;
}

- (BOOL)getResourceValue:(id _Nullable *)value forKey:(NSURLResourceKey)key error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(value) {
            *value = nil;
        }

        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return NO;
    }

    return %orig;
}

- (NSDictionary<NSURLResourceKey, id> *)resourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        if(error) {
            *error = [Shadow fileErrorWithCode:NSFileReadNoSuchFileError path:[self path] url:self];
        }

        return nil;
    }

    return %orig;
}

- (BOOL)setResourceValue:(id)value forKey:(NSURLResourceKey)key error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestrictedWithOptions(self, shdw_restriction_write_options())) {
        if(error) {
            *error = [Shadow fileNoSuchFileErrorForURL:self];
        }

        return NO;
    }

    return %orig;
}

- (BOOL)setResourceValues:(NSDictionary<NSURLResourceKey, id> *)keyedValues error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestrictedWithOptions(self, shdw_restriction_write_options())) {
        if(error) {
            *error = [Shadow fileNoSuchFileErrorForURL:self];
        }

        return NO;
    }

    return %orig;
}

// Cache-mutation APIs: no-ops for restricted URLs — the value cache of a
// hidden resource must not be observable or manipulable.
- (void)removeCachedResourceValueForKey:(NSURLResourceKey)key __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        return;
    }

    %orig;
}

- (void)removeAllCachedResourceValues __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        return;
    }

    %orig;
}

- (void)setTemporaryResourceValue:(id)value forKey:(NSURLResourceKey)key __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_resultURLRestricted(self)) {
        return;
    }

    %orig;
}

- (instancetype)initByResolvingBookmarkData:(NSData *)bookmarkData options:(NSURLBookmarkResolutionOptions)options relativeToURL:(NSURL *)relativeURL bookmarkDataIsStale:(BOOL *)isStale error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    self = %orig;

    if(isCallerExternal() && self && _shdw_resultURLRestricted(self)) {
        // Clear the stale/output values: a denied resolution reports neither
        // staleness nor a URL.
        if(isStale) {
            *isStale = NO;
        }

        if(error) {
            *error = [Shadow fileNoSuchFileErrorForURL:self];
        }

        return nil;
    }

    return self;
}

+ (NSURL *)URLByResolvingBookmarkData:(NSData *)bookmarkData options:(NSURLBookmarkResolutionOptions)options relativeToURL:(NSURL *)relativeURL bookmarkDataIsStale:(BOOL *)isStale error:(NSError * _Nullable *)error __attribute__((annotate("hookkit:allow_inherited"))) {
    NSURL* result = %orig;

    if(isCallerExternal() && _shdw_resultURLRestricted(result)) {
        if(isStale) {
            *isStale = NO;
        }

        if(error) {
            *error = [Shadow fileNoSuchFileErrorForURL:result];
        }

        return nil;
    }

    return result;
}

+ (NSDictionary<NSURLResourceKey, id> *)resourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys fromBookmarkData:(NSData *)bookmarkData __attribute__((annotate("hookkit:allow_inherited"))) {
    NSDictionary* result = %orig;

    if(isCallerExternal() && result) {
        // No URL output to classify, so classify the bookmark's target. The
        // hooked resolver above answers this internal call unfiltered.
        NSURL* resolved = [NSURL URLByResolvingBookmarkData:bookmarkData options:0 relativeToURL:nil bookmarkDataIsStale:NULL error:NULL];

        if(!resolved || _shdw_resultURLRestricted(resolved)) {
            return nil;
        }
    }

    return result;
}
%end
%end

%group shadowhook_NSURLSession
%hook NSURLSession
// Blocked-task helper (C0-3): create a REAL suspended task via %orig, wrap
// its completion so the caller gets exactly one asynchronous
// NSURLErrorFileDoesNotExist delivery, cancel the task before any I/O, and
// return the native task — never nil, per the NSURLSession nonnull contract.
// The wrapper swallows whatever the session later reports (cancellation) so
// the caller's handler fires exactly once, from our dispatch. Non-completion
// variants return the cancelled task: its failure surfaces through the
// delegate callbacks per the NSURLSession contract.
static NSError* _shdw_sessionBlockedError(void) {
    return [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorFileDoesNotExist userInfo:nil];
}

static BOOL _shdw_requestRestricted(NSURLRequest* request) {
    return request && [_shadow isURLRestricted:[request URL]];
}

static void _shdw_deliverBlockedCompletion(NSURLSession* session, void (^completionHandler)(void)) {
    if(completionHandler) {
        NSOperationQueue* queue = session.delegateQueue;
        if(queue) {
            [queue addOperationWithBlock:completionHandler];
        } else {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), completionHandler);
        }
    }
}

- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && [_shadow isURLRestricted:url]) {
        NSURLSessionDataTask* task = %orig;
        [task cancel];

        return task;
    }

    return %orig;
}

- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && [_shadow isURLRestricted:url]) {
        // roothide logos cannot parse block literals inside %orig(...) args.
        void (^swallow)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
            // swallow — the blocked completion below is the only one delivered
        };
        NSURLSessionDataTask* task = %orig(url, swallow);

        [task cancel];

        _shdw_deliverBlockedCompletion(self, ^{
            completionHandler(nil, nil, _shdw_sessionBlockedError());
        });

        return task;
    }

    return %orig;
}

- (NSURLSessionDownloadTask *)downloadTaskWithURL:(NSURL *)url __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && [_shadow isURLRestricted:url]) {
        NSURLSessionDownloadTask* task = %orig;
        [task cancel];

        return task;
    }

    return %orig;
}

- (NSURLSessionDownloadTask *)downloadTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && [_shadow isURLRestricted:url]) {
        // roothide logos cannot parse block literals inside %orig(...) args.
        void (^swallow)(NSURL *, NSURLResponse *, NSError *) = ^(NSURL *location, NSURLResponse *response, NSError *error) {
            // swallow
        };
        NSURLSessionDownloadTask* task = %orig(url, swallow);

        [task cancel];

        _shdw_deliverBlockedCompletion(self, ^{
            completionHandler(nil, nil, _shdw_sessionBlockedError());
        });

        return task;
    }

    return %orig;
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && (_shdw_requestRestricted(request) || [_shadow isURLRestricted:fileURL])) {
        NSURLSessionUploadTask* task = %orig;
        [task cancel];

        return task;
    }

    return %orig;
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && (_shdw_requestRestricted(request) || [_shadow isURLRestricted:fileURL])) {
        // roothide logos cannot parse block literals inside %orig(...) args.
        void (^swallow)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
            // swallow
        };
        NSURLSessionUploadTask* task = %orig(request, fileURL, swallow);

        [task cancel];

        _shdw_deliverBlockedCompletion(self, ^{
            completionHandler(nil, nil, _shdw_sessionBlockedError());
        });

        return task;
    }

    return %orig;
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_requestRestricted(request)) {
        NSURLSessionDataTask* task = %orig;
        [task cancel];

        return task;
    }

    return %orig;
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_requestRestricted(request)) {
        // roothide logos cannot parse block literals inside %orig(...) args.
        void (^swallow)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
            // swallow
        };
        NSURLSessionDataTask* task = %orig(request, swallow);

        [task cancel];

        _shdw_deliverBlockedCompletion(self, ^{
            completionHandler(nil, nil, _shdw_sessionBlockedError());
        });

        return task;
    }

    return %orig;
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_requestRestricted(request)) {
        NSURLSessionDownloadTask* task = %orig;
        [task cancel];

        return task;
    }

    return %orig;
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler __attribute__((annotate("hookkit:allow_inherited"))) {
    if(isCallerExternal() && _shdw_requestRestricted(request)) {
        // roothide logos cannot parse block literals inside %orig(...) args.
        void (^swallow)(NSURL *, NSURLResponse *, NSError *) = ^(NSURL *location, NSURLResponse *response, NSError *error) {
            // swallow
        };
        NSURLSessionDownloadTask* task = %orig(request, swallow);

        [task cancel];

        _shdw_deliverBlockedCompletion(self, ^{
            completionHandler(nil, nil, _shdw_sessionBlockedError());
        });

        return task;
    }

    return %orig;
}
%end
%end

// Pre-hook original IMPs for the NSURLSession methods a swizzle-origin check
// probes; a dladdr on the hooked IMP must resolve to Foundation, not ShadowCore.
static const char* const kShadowURLSessionSelectors[] = {
    "dataTaskWithURL:completionHandler:",
    "dataTaskWithRequest:completionHandler:",
};

void shdw_universal_nsurl(SHDWHookSession* hooks) {
    Class sessionCls = objc_getClass("NSURLSession");
    void* originals[sizeof(kShadowURLSessionSelectors) / sizeof(kShadowURLSessionSelectors[0])] = {0};
    Method methods[sizeof(kShadowURLSessionSelectors) / sizeof(kShadowURLSessionSelectors[0])] = {0};
    for(size_t i = 0; i < sizeof(kShadowURLSessionSelectors) / sizeof(kShadowURLSessionSelectors[0]); i++) {
        methods[i] = sessionCls ? class_getInstanceMethod(sessionCls, sel_registerName(kShadowURLSessionSelectors[i])) : NULL;
        if(methods[i]) originals[i] = (void*)method_getImplementation(methods[i]);
    }

    %init(shadowhook_NSURL);
    %init(shadowhook_NSURLSession);
    if(!shdw_original_CFURLCreateBookmarkData) {
        shdw_original_CFURLCreateBookmarkData = dlsym(RTLD_DEFAULT, "CFURLCreateBookmarkData");
        if(shdw_original_CFURLCreateBookmarkData) {
            [hooks hookRebindSymbol:@"CFURLCreateBookmarkData" withReplacement:(void*)shdw_CFURLCreateBookmarkData outOldPtr:NULL];
            SHDWRememberHookedIMPRemap((void*)shdw_CFURLCreateBookmarkData, (void*)shdw_original_CFURLCreateBookmarkData);
        }
    }
    if(!shdw_original_CFURLResourceIsReachable) {
        shdw_original_CFURLResourceIsReachable = dlsym(RTLD_DEFAULT, "CFURLResourceIsReachable");
        if(shdw_original_CFURLResourceIsReachable) {
            [hooks hookRebindSymbol:@"CFURLResourceIsReachable" withReplacement:(void*)shdw_CFURLResourceIsReachable outOldPtr:NULL];
            SHDWRememberHookedIMPRemap((void*)shdw_CFURLResourceIsReachable, (void*)shdw_original_CFURLResourceIsReachable);
        }
    }

    // Record replacement (post-hook IMP) -> original in the dladdr remap table.
    for(size_t i = 0; i < sizeof(kShadowURLSessionSelectors) / sizeof(kShadowURLSessionSelectors[0]); i++) {
        if(methods[i] && originals[i]) {
            IMP hooked = method_getImplementation(methods[i]);
            if((void*)hooked != originals[i]) {
                SHDWRememberHookedIMPRemap((const void*)hooked, originals[i]);
                IMP viaClass = sessionCls ? class_getMethodImplementation(sessionCls, sel_registerName(kShadowURLSessionSelectors[i])) : NULL;
                if(viaClass) SHDWRememberHookedIMPRemap((const void*)viaClass, originals[i]);
            }
        }
    }
}
