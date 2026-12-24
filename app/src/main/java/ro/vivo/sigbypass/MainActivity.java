package ro.vivo.sigbypass;

import android.app.Activity;
import android.os.Bundle;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        TextView tv = new TextView(this);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        tv.setTextSize(15f);
        tv.setText(
                "VivoSigBypass (OriginOS 6 / Android 16)\n\n" +
                "1. Activează modulul în LSPosed Manager.\n" +
                "2. Verifică că scopul include System Framework (android).\n" +
                "3. Repornește telefonul.\n" +
                "4. Pentru diagnostic, verifică logurile LSPosed filtrate după: [VivoSigBypass]\n\n" +
                "Hook-uri active:\n" +
                "- Bypass checkDowngrade (inclusiv sub versiunea din /system)\n" +
                "- Bypass isDowngradePermitted (cu protecție pentru APEX)\n" +
                "- Bypass verifySignatures / matchSignatureInSystem / compat / recover\n" +
                "- Bypass canJoinSharedUserId (previne crash persist.vivo.pkg.mismatch)\n" +
                "- Păstrare aplicații de sistem resenate după reboot (scanPackageForInitLI)\n" +
                "- Bypass KeySetManagerService upgrade keysets\n" +
                "- Bypass assertMinSignatureSchemeIsValid\n" +
                "- Bypass semnătură split APK în PackageInstallerSession\n" +
                "- Hook dinamic IVivoPms (restricții instalare & verificare ADB)"
        );

        scroll.addView(tv);
        setContentView(scroll);
    }
}
