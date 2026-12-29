(* test_scrypt.sml -- RFC 7914 scrypt known-answer tests plus parameter
   validation.

   The N=1024, r=8, p=16 reference vector is genuinely memory-hard and takes a
   few seconds (notably under Poly/ML); it is included for byte-exact coverage
   against the spec. *)

structure ScryptTests =
struct
  open Harness
  open Support

  fun run () =
    let
      val () = section "scrypt (RFC 7914)"

      val () = checkString "scrypt(\"\",\"\",N=16,r=1,p=1,64)"
        (#expect scryptEmpty,
         toHex (Kdf.scrypt {password = #password scryptEmpty, salt = #salt scryptEmpty,
                            n = #n scryptEmpty, r = #r scryptEmpty, p = #p scryptEmpty,
                            dkLen = #dkLen scryptEmpty}))

      val () = checkString "scrypt(\"password\",\"NaCl\",N=1024,r=8,p=16,64)"
        (#expect scryptNaCl,
         toHex (Kdf.scrypt {password = #password scryptNaCl, salt = #salt scryptNaCl,
                            n = #n scryptNaCl, r = #r scryptNaCl, p = #p scryptNaCl,
                            dkLen = #dkLen scryptNaCl}))

      val () = section "scrypt determinism + dkLen"
      val a = Kdf.scrypt {password="pw", salt="salt", n=16, r=2, p=1, dkLen=32}
      val b = Kdf.scrypt {password="pw", salt="salt", n=16, r=2, p=1, dkLen=32}
      val () = check "same inputs -> same output" (a = b)
      val () = checkInt "dkLen honoured" (32, String.size a)
      val () = check "different salt -> different output"
        (a <> Kdf.scrypt {password="pw", salt="salt2", n=16, r=2, p=1, dkLen=32})

      val () = section "scrypt parameter validation"
      val () = checkRaises "n not power of two raises"
        (fn () => Kdf.scrypt {password="", salt="", n=15, r=1, p=1, dkLen=16})
      val () = checkRaises "n = 1 raises"
        (fn () => Kdf.scrypt {password="", salt="", n=1, r=1, p=1, dkLen=16})
      val () = checkRaises "r = 0 raises"
        (fn () => Kdf.scrypt {password="", salt="", n=16, r=0, p=1, dkLen=16})
      val () = checkRaises "dkLen = 0 raises"
        (fn () => Kdf.scrypt {password="", salt="", n=16, r=1, p=1, dkLen=0})
      fun rejects (n, r, p, dkLen) =
        raisesKdf (fn () => Kdf.scrypt {password="", salt="", n=n, r=r, p=p, dkLen=dkLen})
      val () = check "oversized r raises Kdf, not Overflow"
        (rejects (2, 8388609, 1, 1) andalso rejects (2, 16777216, 1, 1)
         andalso rejects (2, 2147483647, 1, 1))
      val () = check "oversized p raises Kdf, not Overflow"
        (rejects (2, 1, 8388609, 1) andalso rejects (2, 1, 16777216, 1)
         andalso rejects (2, 1, 2147483647, 1))
      val () = check "oversized r*p raises Kdf, not Overflow"
        (rejects (2, 4096, 4096, 1) andalso rejects (2, 65536, 65536, 1))
      val () = check "oversized dkLen raises Kdf, not Overflow"
        (rejects (2, 1, 1, 1073741825) andalso rejects (2, 1, 1, 2147483647))
      val () = check "n >= 2^(16*r) raises Kdf"
        (rejects (65536, 1, 1, 16) andalso rejects (131072, 1, 1, 16))
      val () = checkInt "n = 2^15, r = 1 is still accepted"
        (16, String.size (Kdf.scrypt {password="", salt="", n=32768, r=1, p=1, dkLen=16}))
    in () end
end
