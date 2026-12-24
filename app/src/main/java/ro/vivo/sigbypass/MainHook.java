package ro.vivo.sigbypass;

import java.lang.reflect.Method;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "[VivoSigBypass] ";

    // Setează pe true doar dacă o aplicație de sistem resemnată pierde permisiuni
    // cu protectionLevel="signature" și dă SecurityException la rulare.
    private static final boolean ALLOW_SIGNATURE_PERM_MISMATCH = false;

    // Setează pe true doar dacă vrei explicit downgrade pe module APEX (risc de soft-brick).
    private static final boolean ALLOW_APEX_DOWNGRADE = false;

    private static final ThreadLocal<Integer> IN_SCAN_INIT = new ThreadLocal<>();
    private static final ThreadLocal<Integer> IN_INSTALL_FLOW = new ThreadLocal<>();
    private static final ThreadLocal<Integer> IN_SESSION_SIG_CHECK = new ThreadLocal<>();
    private static final ThreadLocal<Integer> IN_APEX_VERIFY = new ThreadLocal<>();

    private static final Set<String> HOOKED_VIVO_CLASSES = ConcurrentHashMap.newKeySet();

    private static void log(String msg) {
        XposedBridge.log(TAG + msg);
    }

    private static void enter(ThreadLocal<Integer> tl) {
        Integer cur = tl.get();
        tl.set(cur == null ? 1 : cur + 1);
    }

    private static void exit(ThreadLocal<Integer> tl) {
        Integer cur = tl.get();
        if (cur == null || cur <= 1) {
            tl.set(0);
        } else {
            tl.set(cur - 1);
        }
    }

    private static boolean isActive(ThreadLocal<Integer> tl) {
        Integer cur = tl.get();
        return cur != null && cur > 0;
    }

    private static XC_MethodHook scopeHook(final ThreadLocal<Integer> tl) {
        return new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                enter(tl);
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                exit(tl);
            }
        };
    }

    private static XC_MethodHook returnConst(final Object value) {
        return new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                param.setResult(value);
            }
        };
    }

    private static void hookAllSafe(Class<?> cls, String methodName, XC_MethodHook hook) {
        if (cls == null) return;
        try {
            Set<XC_MethodHook.Unhook> hooks = XposedBridge.hookAllMethods(cls, methodName, hook);
            log("Hooked " + cls.getName() + "." + methodName + " (" + hooks.size() + ")");
        } catch (Throwable t) {
            log("Failed hook " + cls.getName() + "." + methodName + ": " + t);
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!"android".equals(lpparam.packageName)) {
            return;
        }

        ClassLoader cl = lpparam.classLoader;
        log("Initializing inside system_server for Vivo OriginOS 6 / Android 16");

        hookPackageManagerServiceUtils(cl);
        hookInstallPackageHelper(cl);
        hookReconcilePackageUtils(cl);
        hookKeySetManagerService(cl);
        hookScanPackageUtils(cl);
        hookSigningDetails(cl);
        hookPackageInstallerSession(cl);
        hookVivoPmsDynamic(cl);
    }

    private void hookPackageManagerServiceUtils(ClassLoader cl) {
        Class<?> pmsUtils = XposedHelpers.findClassIfExists(
                "com.android.server.pm.PackageManagerServiceUtils", cl);
        if (pmsUtils == null) {
            log("PackageManagerServiceUtils not found");
            return;
        }

        // Acoperă toate cele 3 supraîncărcări checkDowngrade (inclusiv system preloaded image)
        hookAllSafe(pmsUtils, "checkDowngrade", returnConst(null));

        // Permisiune downgrade, protejând modulele APEX
        hookAllSafe(pmsUtils, "isDowngradePermitted", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (!ALLOW_APEX_DOWNGRADE && isActive(IN_APEX_VERIFY)) {
                    return;
                }
                param.setResult(true);
            }
        });

        // Bypass verificări de semnătură la instalare/reconciliere
        hookAllSafe(pmsUtils, "verifySignatures", returnConst(false));
        hookAllSafe(pmsUtils, "matchSignatureInSystem", returnConst(true));
        hookAllSafe(pmsUtils, "matchSignaturesCompat", returnConst(true));
        hookAllSafe(pmsUtils, "matchSignaturesRecover", returnConst(true));
        hookAllSafe(pmsUtils, "comparePackageSignatures", returnConst(true));

        // CRITIC pentru OriginOS 6: previne persist.vivo.pkg.mismatch & IllegalStateException la sharedUserId
        hookAllSafe(pmsUtils, "canJoinSharedUserId", returnConst(true));

        // compareSignatures / compareSignatureArrays -> 0 (SIGNATURE_MATCH) doar în fluxul de instalare/scanare
        XC_MethodHook matchInInstall = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (isActive(IN_INSTALL_FLOW) || isActive(IN_SCAN_INIT)) {
                    param.setResult(0);
                }
            }
        };
        hookAllSafe(pmsUtils, "compareSignatures", matchInInstall);
        hookAllSafe(pmsUtils, "compareSignatureArrays", matchInInstall);
    }

    private void hookInstallPackageHelper(ClassLoader cl) {
        Class<?> iph = XposedHelpers.findClassIfExists(
                "com.android.server.pm.InstallPackageHelper", cl);
        if (iph == null) {
            log("InstallPackageHelper not found");
            return;
        }

        // Scop pentru păstrarea aplicațiilor de sistem modificate la boot (evită deletePackageLIF)
        hookAllSafe(iph, "scanPackageForInitLI", scopeHook(IN_SCAN_INIT));

        // Scop pentru fluxurile de pregătire și verificare versiune
        hookAllSafe(iph, "preparePackage", scopeHook(IN_INSTALL_FLOW));
        hookAllSafe(iph, "verifyReplacingVersionCodeForApex", scopeHook(IN_APEX_VERIFY));

        // Elimină verificarea strictă de semnătură față de /system
        hookAllSafe(iph, "needSignatureMatchToSystem", returnConst(false));

        if (ALLOW_SIGNATURE_PERM_MISMATCH) {
            hookAllSafe(iph, "doesSignatureMatchForPermissions", returnConst(true));
        }
    }

    private void hookReconcilePackageUtils(ClassLoader cl) {
        Class<?> rpu = XposedHelpers.findClassIfExists(
                "com.android.server.pm.ReconcilePackageUtils", cl);
        if (rpu == null) {
            log("ReconcilePackageUtils not found");
            return;
        }
        hookAllSafe(rpu, "reconcilePackages", scopeHook(IN_INSTALL_FLOW));
    }

    private void hookKeySetManagerService(ClassLoader cl) {
        Class<?> kms = XposedHelpers.findClassIfExists(
                "com.android.server.pm.KeySetManagerService", cl);
        if (kms == null) {
            log("KeySetManagerService not found");
            return;
        }
        hookAllSafe(kms, "shouldCheckUpgradeKeySetLocked", returnConst(false));
        hookAllSafe(kms, "checkUpgradeKeySetLocked", returnConst(true));
    }

    private void hookScanPackageUtils(ClassLoader cl) {
        Class<?> spu = XposedHelpers.findClassIfExists(
                "com.android.server.pm.ScanPackageUtils", cl);
        if (spu == null) {
            log("ScanPackageUtils not found");
            return;
        }
        // Permite și APK-uri v1 pe targetSdk >= 30 fără eroare -103
        hookAllSafe(spu, "assertMinSignatureSchemeIsValid", returnConst(null));
    }

    private void hookSigningDetails(ClassLoader cl) {
        final Class<?> sd = XposedHelpers.findClassIfExists(
                "android.content.pm.SigningDetails", cl);
        if (sd == null) {
            log("SigningDetails not found");
            return;
        }

        // checkCapability(SigningDetails, int) -> true doar în timpul scanPackageForInitLI
        hookAllSafe(sd, "checkCapability", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (!isActive(IN_SCAN_INIT)) {
                    return;
                }
                if (param.args.length == 2
                        && sd.isInstance(param.args[0])
                        && param.args[1] instanceof Integer) {
                    param.setResult(true);
                }
            }
        });

        // signaturesMatchExactly(SigningDetails) -> true doar în validările din PackageInstallerSession
        hookAllSafe(sd, "signaturesMatchExactly", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (!isActive(IN_SESSION_SIG_CHECK)) {
                    return;
                }
                if (param.args.length == 1 && sd.isInstance(param.args[0])) {
                    param.setResult(true);
                }
            }
        });
    }

    private void hookPackageInstallerSession(ClassLoader cl) {
        Class<?> pis = XposedHelpers.findClassIfExists(
                "com.android.server.pm.PackageInstallerSession", cl);
        if (pis == null) {
            log("PackageInstallerSession not found");
            return;
        }

        XC_MethodHook sessionScope = scopeHook(IN_SESSION_SIG_CHECK);
        hookAllSafe(pis, "assertApkConsistentLocked", sessionScope);
        hookAllSafe(pis, "validateApkInstallLocked", sessionScope);
        hookAllSafe(pis, "verifySdmSignatures", sessionScope);

        // Restricții Vivo apelate din PackageInstallerSession.verifyNonStaged / setPermissionsResult
        hookAllSafe(pis, "isInstallRestriction", returnConst(false));
        hookAllSafe(pis, "isNeedVerifyAdbInstall", returnConst(false));
    }

    private void hookVivoPmsDynamic(ClassLoader cl) {
        Class<?> pms = XposedHelpers.findClassIfExists(
                "com.android.server.pm.PackageManagerService", cl);
        if (pms == null) {
            log("PackageManagerService not found");
            return;
        }

        hookAllSafe(pms, "getVivoInjectInstance", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Object vivoPms = param.getResult();
                if (vivoPms != null) {
                    hookVivoPmsImpl(vivoPms.getClass());
                }
            }
        });
    }

    private void hookVivoPmsImpl(Class<?> implClass) {
        String name = implClass.getName();
        if (!HOOKED_VIVO_CLASSES.add(name)) {
            return;
        }
        log("Discovered concrete IVivoPms implementation: " + name);

        hookAllSafe(implClass, "checkInstallingApkIsShouldBeForbid", returnConst(null));
        hookAllSafe(implClass, "checkInstall", returnConst(null));
        hookAllSafe(implClass, "interruptInstallWebView", returnConst(null));
        hookAllSafe(implClass, "isInstallRestriction", returnConst(false));
        hookAllSafe(implClass, "isNeedVerifyAdbInstall", returnConst(false));

        // Log informativ opțional dacă vrei să confirmi metodele disponibile în vivo-services.jar
        for (Method m : implClass.getDeclaredMethods()) {
            String mn = m.getName();
            if (mn.toLowerCase().contains("downgrade") || mn.toLowerCase().contains("sig")) {
                log("Candidate method in " + name + ": " + m.toGenericString());
            }
        }
    }
}
