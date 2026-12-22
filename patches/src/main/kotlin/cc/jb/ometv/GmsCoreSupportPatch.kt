/*
 * GmsCore (MicroG) support for OmeTV.
 *
 * Adapted from Morphe's shared GmsCoreSupportPatch (GPLv3):
 * https://github.com/MorpheApp/morphe-patches
 * Original hard forked code from ReVanced:
 * https://github.com/ReVanced/revanced-patches
 */

package cc.jb.ometv

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.StringComparisonType
import app.morphe.patcher.extensions.InstructionExtensions.addInstructionsWithLabels
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.patch.*
import app.morphe.patcher.string
import app.morphe.patcher.util.matchAllMethodIndicesForEach
import app.morphe.patcher.util.returnEarly
import app.morphe.patcher.util.smali.ExternalLabel
import cc.jb.ometv.GmsConstants.ACTIONS
import cc.jb.ometv.GmsConstants.AUTHORITIES
import cc.jb.ometv.GmsConstants.PERMISSIONS
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference

private const val OMETV_PACKAGE_NAME = "omegle.tv"
private const val GMS_VENDOR = "app.revanced"

// SHA-1 of the original OmeTV signing certificate (CN=Pavel Movchan, O=Chat Alternative).
private const val OMETV_SIGNATURE = "e54be531ae3bc3c7fc1904e740a3670724414c2e"

// Obfuscated GoogleApiAvailabilityLight.isGooglePlayServicesAvailable(Context, int).
private object GooglePlayServicesAvailable : Fingerprint(
    returnType = "I",
    parameters = listOf("Landroid/content/Context;", "I"),
    strings = listOf(" requires Google Play services, but they are missing."),
)

// Obfuscated androidx.credentials framework (Android 14+) provider.
private object FrameworkProviderGetCredential : Fingerprint(
    returnType = "V",
    strings = listOf("Your device doesn't support credential manager"),
)
private object FrameworkProviderAvailable : Fingerprint(
    classFingerprint = FrameworkProviderGetCredential,
    name = "isAvailableOnDevice",
    returnType = "Z",
    parameters = emptyList(),
)

private object PlayServicesProviderAvailable : Fingerprint(
    definingClass = "Landroidx/credentials/playservices/CredentialProviderPlayServicesImpl;",
    name = "isAvailableOnDevice",
    returnType = "Z",
    parameters = listOf("I"),
)

// The package is not renamed: MicroG resolves the spoofed package on the device
// to verify it, so a renamed copy fails Google sign-in with INVALID_APPID.
private val gmsCoreSupportResourcePatch = resourcePatch {
    execute {
        val manifest = get("AndroidManifest.xml")
        manifest.writeText(
            manifest.readText().replace("com.google.android.c2dm", "$GMS_VENDOR.android.c2dm"),
        )

        document("AndroidManifest.xml").use { document ->
            val application = document.getElementsByTagName("application").item(0)

            fun metaData(name: String, value: String) {
                application.appendChild(
                    document.createElement("meta-data").apply {
                        setAttribute("android:name", name)
                        setAttribute("android:value", value)
                    },
                )
            }

            metaData("$GMS_VENDOR.android.gms.SPOOFED_PACKAGE_NAME", OMETV_PACKAGE_NAME)
            metaData("$GMS_VENDOR.android.gms.SPOOFED_PACKAGE_SIGNATURE", OMETV_SIGNATURE)
            metaData("app.revanced.MICROG_PACKAGE_NAME", "$GMS_VENDOR.android.gms")

            val queries = document.getElementsByTagName("queries").item(0)
                ?: document.createElement("queries").also { document.documentElement.appendChild(it) }
            queries.appendChild(
                document.createElement("package").apply {
                    setAttribute("android:name", "$GMS_VENDOR.android.gms")
                },
            )
        }
    }
}

@Suppress("unused")
val gmsCoreSupportPatch = bytecodePatch(
    name = "GmsCore support",
    description = "Use MicroG-RE (app.revanced.android.gms) instead of Google Play services, " +
        "including Google sign-in. Only for devices without Google Play services.",
    default = false,
) {
    compatibleWith(Compatibility(
        name = "OmeTV", packageName = OMETV_PACKAGE_NAME, apkFileType = ApkFileType.XAPK,
        appIconColor = 0xFF6C00,
        targets = listOf(AppTarget(version = "605120", minSdk = 32,
            versionCodes = mapOf(SupportedAbi.ARM64_V8A to 605120)))
    ))
    dependsOn(gmsCoreSupportResourcePatch)

    execute {
        // MicroG is not signed by Google, so the availability check would fail.
        GooglePlayServicesAvailable.method.returnEarly(0)

        // Android 14+: skip the system Credential Manager, which has no Google
        // provider without Play services, and fall back to the Play services provider.
        FrameworkProviderAvailable.method.returnEarly(false)

        // Report GMS >= 252400000 as unavailable so sign-in uses BeginSignIn
        // instead of the identity credentials API, which MicroG does not support.
        PlayServicesProviderAvailable.method.apply {
            addInstructionsWithLabels(
                0,
                """
                    const v0, 252400000
                    if-lt p1, v0, :allowed
                    const/4 v0, 0x0
                    return v0
                """,
                ExternalLabel("allowed", getInstruction(0)),
            )
        }

        fun replaceStrings(fromString: String, toString: String) {
            string(fromString).matchAllMethodIndicesForEach(requireMatches = false) { index ->
                val register = getInstruction<OneRegisterInstruction>(index).registerA
                replaceInstruction(
                    index,
                    BuilderInstruction21c(Opcode.CONST_STRING, register, ImmutableStringReference(toString)),
                )
            }
        }

        replaceStrings("com.google", GMS_VENDOR)
        replaceStrings("com.google.android.gms", "$GMS_VENDOR.android.gms")
        (PERMISSIONS + ACTIONS + AUTHORITIES).forEach {
            replaceStrings(it, it.replace("com.google", GMS_VENDOR))
        }

        val authorityPrefixes = AUTHORITIES.map { it to "content://$it" }
        string("content://", StringComparisonType.STARTS_WITH)
            .matchAllMethodIndicesForEach(requireMatches = false) { index ->
                val instruction = getInstruction<ReferenceInstruction>(index)
                val value = (instruction.reference as StringReference).string
                val (authority, prefix) = authorityPrefixes.firstOrNull { (_, prefix) -> value.startsWith(prefix) }
                    ?: return@matchAllMethodIndicesForEach
                replaceInstruction(
                    index,
                    BuilderInstruction21c(
                        Opcode.CONST_STRING,
                        (instruction as OneRegisterInstruction).registerA,
                        ImmutableStringReference(
                            value.replace(prefix, "content://" + authority.replace("com.google", GMS_VENDOR)),
                        ),
                    ),
                )
            }
    }
}
