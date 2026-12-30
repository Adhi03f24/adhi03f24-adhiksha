/*
 * YARA rules detecting Android SMS/OTP interception, accessibility abuse,
 * and embedded synthetic/live C2 markers in both binary and plain-XML/text APKs.
 */

rule android_sms_accessibility_stealer
{
    meta:
        description = "Detects Android manifest requesting SMS read/receive plus accessibility or APK drop permissions"
        severity = "high"
        category = "android_otp_stealer"
    strings:
        $perm_read_sms = "READ_SMS" ascii wide nocase
        $perm_recv_sms = "RECEIVE_SMS" ascii wide nocase
        $perm_a11y = "BIND_ACCESSIBILITY_SERVICE" ascii wide nocase
        $perm_install = "REQUEST_INSTALL_PACKAGES" ascii wide nocase
        $cleartext = "usesCleartextTraffic=\"true\"" ascii wide nocase
    condition:
        ($perm_read_sms and $perm_recv_sms) or
        ($perm_a11y and any of ($perm_read_sms, $perm_recv_sms, $perm_install)) or
        ($perm_install and $cleartext and any of ($perm_read_sms, $perm_recv_sms))
}

rule android_embedded_c2_indicators
{
    meta:
        description = "Detects embedded Firebase RTDB, Telegram bot token, UPI mule, or developer build path markers"
        severity = "medium"
        category = "android_c2_markers"
    strings:
        $fb_live_1 = ".firebaseio.com" ascii wide nocase
        $fb_live_2 = ".firebasedatabase.app" ascii wide nocase
        $fb_demo = "-default-rtdb.invalid" ascii wide nocase
        $tg_bot = /bot[0-9]{6,12}:[A-Za-z0-9_-]{20,64}/ ascii
        $tg_key = "telegram_bot" ascii wide nocase
        $upi_demo = "@okfake" ascii wide nocase
        $build_path = "AndroidStudioProjects" ascii wide nocase
        $utility_lure = "kseb-kyc" ascii wide nocase
    condition:
        2 of them
}
