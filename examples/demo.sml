(* sml-kdf demo: derive keys with HKDF (extract + expand) and scrypt from fixed
   inputs, printing the results as hex. Fully deterministic and byte-identical
   across MLton and Poly/ML. The scrypt parameters are kept small so the demo
   runs quickly. *)

fun line s = print (s ^ "\n")

fun toHex s =
  String.concat (List.map (fn c =>
    let val v = Char.ord c
        fun d x = String.str (String.sub ("0123456789abcdef", x))
    in d (v div 16) ^ d (v mod 16) end) (String.explode s))

val () = line "sml-kdf demo"
val () = line "============"

val ikm  = "input keying material"
val salt = "salt value"
val info = "app context v1"

val prk = Kdf.Hkdf.extract Kdf.HmacSha256 {salt = salt, ikm = ikm}
val okm = Kdf.Hkdf.derive Kdf.HmacSha256
            {salt = salt, ikm = ikm, info = info, len = 32}

val () = line "HKDF-SHA256:"
val () = line ("  PRK (extract)    : " ^ toHex prk)
val () = line ("  OKM (expand, 32) : " ^ toHex okm)

val sc = Kdf.scrypt {password = "correct horse", salt = "battery staple",
                     n = 256, r = 8, p = 1, dkLen = 32}
val () = line ""
val () = line "scrypt (N=256, r=8, p=1, dkLen=32):"
val () = line ("  derived key      : " ^ toHex sc)
