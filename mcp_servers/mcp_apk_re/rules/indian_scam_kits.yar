/*
 * Expanded YARA ruleset targeting Indian cyber-fraud Android APK kits.
 * Automatically loaded alongside common/yara_rules by yara_engine.py.
 */

rule IN_SMS_Telegram_OTP_Stealer
{
    meta:
        description = "Detects Android SMS/OTP interceptors exfiltrating to Telegram Bot API"
        severity = "critical"
        category = "indian_scam_kit"
    strings:
        $sms_perm = "RECEIVE_SMS" ascii wide
        $sms_cls = "SmsMessage" ascii wide
        $tg_bot_url = "api.telegram.org/bot" ascii wide nocase
        $tg_send = "sendMessage" ascii wide
    condition:
        ($sms_perm or $sms_cls) and ($tg_bot_url or $tg_send)
}

rule IN_Fake_Utility_Govt_Lure
{
    meta:
        description = "Detects Indian utility/government lure APKs requesting SMS read or Accessibility abuse"
        severity = "high"
        category = "indian_scam_kit"
    strings:
        $lure_kseb = "KSEB" ascii wide nocase
        $lure_echallan = /e-?challan/ ascii wide nocase
        $lure_rto = "RTO Challan" ascii wide nocase
        $lure_pmkisan = /pm[- ]?kisan/ ascii wide nocase
        $lure_kyc = "KYC Update" ascii wide nocase
        $lure_electricity = "Electricity Bill" ascii wide nocase
        $lure_mparivahan = "mParivahan" ascii wide nocase
        $perm_read_sms = "READ_SMS" ascii wide
        $perm_a11y = "BIND_ACCESSIBILITY_SERVICE" ascii wide
    condition:
        2 of ($lure_*) and any of ($perm_*)
}

rule IN_Accessibility_Overlay_Abuse
{
    meta:
        description = "Detects Android Accessibility Service abuse combining window-state hooks with global actions"
        severity = "high"
        category = "indian_scam_kit"
    strings:
        $perm_a11y = "BIND_ACCESSIBILITY_SERVICE" ascii wide
        $global_action = "performGlobalAction" ascii wide
        $win_state = "TYPE_WINDOW_STATE_CHANGED" ascii wide
    condition:
        all of them
}

rule IN_Firebase_DeviceAdmin_Persistence
{
    meta:
        description = "Detects Android APKs pairing Firebase RTDB C2 endpoints with Device Admin persistence"
        severity = "high"
        category = "indian_scam_kit"
    strings:
        $fb_legacy = "firebaseio.com" ascii wide nocase
        $fb_regional = "firebasedatabase.app" ascii wide nocase
        $admin_perm = "BIND_DEVICE_ADMIN" ascii wide
        $admin_recv = "DeviceAdminReceiver" ascii wide
    condition:
        any of ($fb_*) and any of ($admin_*)
}
