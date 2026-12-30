(* support.sml -- hex helpers plus the canonical RFC 5869 (HKDF) and RFC 7914
   (scrypt) test vectors.

   HKDF: RFC 5869 Appendix A test cases 1, 2 and 3 (all HMAC-SHA-256).
   scrypt: RFC 7914 Section 12 reference vectors. *)

structure Support =
struct
  fun fromHex s =
    let
      val s = String.translate
                (fn c => if Char.isSpace c then "" else String.str c) s
      fun hd c =
        if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
        else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
        else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
        else raise Fail ("bad hex char: " ^ String.str c)
      val n = String.size s div 2
    in
      String.implode (List.tabulate (n, fn i =>
        Char.chr (hd (String.sub (s, 2*i)) * 16 + hd (String.sub (s, 2*i+1)))))
    end

  (* true only for the documented exception, unlike Harness.checkRaises *)
  fun raisesKdf f = (ignore (f ()); false) handle Kdf.Kdf _ => true | _ => false

  fun toHex s =
    String.concat (List.map (fn c =>
      let val v = Char.ord c
          fun d x = String.str (String.sub ("0123456789abcdef", x))
      in d (v div 16) ^ d (v mod 16) end) (String.explode s))

  fun rep n b = String.implode (List.tabulate (n, fn _ => Char.chr b))
  (* bytes lo, lo+1, ..., lo+n-1 *)
  fun range lo n = String.implode (List.tabulate (n, fn i => Char.chr (lo + i)))

  (* ---- RFC 5869 Appendix A, Test Case 1 (SHA-256) ---- *)
  val tc1 =
    { ikm  = rep 22 0x0b
    , salt = fromHex "000102030405060708090a0b0c"
    , info = fromHex "f0f1f2f3f4f5f6f7f8f9"
    , len  = 42
    , prk  = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    , okm  = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
           ^ "34007208d5b887185865" }

  (* ---- Test Case 2 (SHA-256, longer inputs) ---- *)
  val tc2 =
    { ikm  = range 0x00 80
    , salt = range 0x60 80
    , info = range 0xb0 80
    , len  = 82
    , prk  = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
    , okm  = "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
           ^ "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
           ^ "cc30c58179ec3e87c14c01d5c1f3434f1d87" }

  (* ---- Test Case 3 (SHA-256, zero-length salt and info) ---- *)
  val tc3 =
    { ikm  = rep 22 0x0b
    , salt = ""
    , info = ""
    , len  = 42
    , prk  = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    , okm  = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
           ^ "9d201395faa4b61a96c8" }

  (* ---- RFC 7914 scrypt reference vectors ---- *)
  val scryptEmpty =
    { password = "", salt = "", n = 16, r = 1, p = 1, dkLen = 64
    , expect =
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
      ^ "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906" }

  val scryptNaCl =
    { password = "password", salt = "NaCl", n = 1024, r = 8, p = 16, dkLen = 64
    , expect =
        "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
      ^ "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640" }
end
