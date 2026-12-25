#ifndef SHADOW_JB_IDENTIFIERS_H
#define SHADOW_JB_IDENTIFIERS_H
#include <stddef.h>

#if defined(__GNUC__)
#define SHDW_JB_ARRAY_MAYBE_UNUSED __attribute__((unused))
#else
#define SHDW_JB_ARRAY_MAYBE_UNUSED
#endif

static const char *const
    shdw_jb_nsuserdefaults_suites[] SHDW_JB_ARRAY_MAYBE_UNUSED = {
        "com.saurik.Cydia",
        "com.saurik.Cydia.Startup",
        "org.coolstar.sileo",
        "org.coolstar.coolstor",
        "com.unc0ver",
        "com.cydia",
        "com.jailbreak",
        "com.opa334.trollstore",
        "com.opa334.sileo",
        "com.opa334.Dopamine",
        "com.electrateam.chimera",
        "org.coolstar.odyssey",
        "com.spark.meridian",
        "com.xina.jailbreak",
        "com.coolstar.electra",
        "com.roothide.Bootstrap",
        "com.roothide.manager",
        "com.tigisoftware.Filza",
        "ws.hbang.Terminal",
        "ru.domo.cocoatop64",
        "com.undecimus.unc0ver",
        "jp.r333d.taurine",
        "eu.taurine.taurine",
        "com.llsc12.palera1nLoader",
        "com.samiiau.loader",
        "science.xnu.underscore",
        (void *)0,
};

static const char *const
    shdw_jb_preference_domain_ids[] SHDW_JB_ARRAY_MAYBE_UNUSED = {
        "com.opa334.choicyprefs",
        "com.opa334.craneprefs",
        "com.spark.snowboardprefs",
        "com.tigisoftware.Filza",
        "org.coolstar.SileoStore",
        "org.coolstar.coolstor",
        "com.opa334.sileo",
        "ru.domo.cocoatop64",
        "ws.hbang.Terminal",
        "xyz.willy.Zebra",
        "us.diatr.shshd",
        "com.opa334.sandyd",
        "com.opa334.Dopamine",
        "com.xina.jailbreak",
        "org.coolstar.odyssey",
        "com.electrateam.chimera",
        "com.spark.meridian",
        "com.coolstar.electra",
        "com.roothide.Bootstrap",
        "com.roothide.manager",
        "org.coolstar.libhooker",
        "com.ex.substituted",
        "com.undecimus.unc0ver",
        "jp.r333d.taurine",
        "eu.taurine.taurine",
        "com.llsc12.palera1nLoader",
        "com.samiiau.loader",
        "science.xnu.underscore",
        (void *)0,
};

#endif
