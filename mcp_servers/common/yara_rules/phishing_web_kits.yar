/*
 * YARA rules detecting Indian e-Challan, utility bill KYC, and credential/OTP phishing web kits.
 */

rule indian_utility_challan_phish_kit
{
    meta:
        description = "Detects phishing portal templates targeting Indian e-Challan or electricity/utility bill KYC"
        severity = "high"
        category = "phishing_web_kit"
    strings:
        $lure_echallan = "e-Challan" ascii wide nocase
        $lure_echallan_slug = "echallan" ascii wide nocase
        $lure_utility = "Utility Bill KYC" ascii wide nocase
        $lure_elec = "Electricity Bill KYC" ascii wide nocase
        $lure_kseb = "kseb" ascii wide nocase
        $field_vehicle = "vehicle_no" ascii wide nocase
        $field_consumer = "consumer_id" ascii wide nocase
        $exfil_api = "/api/exfil" ascii wide nocase
        $exfil_otp = "demo_otp" ascii wide nocase
        $tracker_ga = "G-DEMOTRACK" ascii wide nocase
        $fb_demo = "default-rtdb.invalid" ascii wide nocase
        $js_fb = "firebaseUrl" ascii wide
        $js_tg = "tgBotRef" ascii wide
    condition:
        any of ($exfil_api, $exfil_otp, $tracker_ga, $fb_demo, $js_fb, $js_tg) and
        any of ($lure_echallan, $lure_echallan_slug, $lure_utility, $lure_elec, $lure_kseb, $field_vehicle, $field_consumer)
}
