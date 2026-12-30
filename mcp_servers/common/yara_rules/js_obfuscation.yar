/*
 * YARA rules detecting common JavaScript encoding, obfuscation, and dynamic code execution primitives.
 */

rule js_obfuscation_primitives
{
    meta:
        description = "Detects Base64 atob decoding, eval, Function constructor, char-code reconstruction, or hex escape runs"
        severity = "medium"
        category = "js_obfuscation"
    strings:
        $atob = "atob(" ascii wide nocase
        $eval = /\beval\s*\(/ ascii wide
        $new_func = /\bnew\s+Function\s*\(/ ascii wide
        $from_char = "String.fromCharCode" ascii wide
        $hex_run = /\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}/ ascii
    condition:
        any of them
}
