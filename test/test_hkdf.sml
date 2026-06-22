(* test_hkdf.sml -- RFC 5869 HKDF known-answer tests plus structural checks. *)

structure HkdfTests =
struct
  open Harness
  open Support

  fun checkCase (name, tc) =
    let
      val {ikm, salt, info, len, prk, okm} = tc
      val gotPrk = Kdf.Hkdf.extract Kdf.HmacSha256 {salt = salt, ikm = ikm}
      val gotOkm = Kdf.Hkdf.derive Kdf.HmacSha256
                     {salt = salt, ikm = ikm, info = info, len = len}
    in
      checkString (name ^ " PRK") (prk, toHex gotPrk);
      checkString (name ^ " OKM") (okm, toHex gotOkm);
      check (name ^ " OKM length") (String.size gotOkm = len)
    end

  fun run () =
    let
      val () = section "HKDF-SHA256 (RFC 5869 Appendix A)"
      val () = checkCase ("TC1", tc1)
      val () = checkCase ("TC2", tc2)
      val () = checkCase ("TC3", tc3)

      val () = section "HKDF structural properties"
      (* extract then expand equals derive *)
      val {ikm, salt, info, len, ...} = tc1
      val prk = Kdf.Hkdf.extract Kdf.HmacSha256 {salt = salt, ikm = ikm}
      val viaExpand = Kdf.Hkdf.expand Kdf.HmacSha256 {prk = prk, info = info, len = len}
      val () = checkString "derive = expand o extract"
        (toHex (Kdf.Hkdf.derive Kdf.HmacSha256 {salt=salt, ikm=ikm, info=info, len=len}),
         toHex viaExpand)
      (* HKDF-SHA512: PRK is 64 bytes; expand is a prefix-stable stream *)
      val prk512 = Kdf.Hkdf.extract Kdf.HmacSha512 {salt = salt, ikm = ikm}
      val () = checkInt "SHA512 PRK length" (64, String.size prk512)
      val okm512a = Kdf.Hkdf.expand Kdf.HmacSha512 {prk=prk512, info=info, len=32}
      val okm512b = Kdf.Hkdf.expand Kdf.HmacSha512 {prk=prk512, info=info, len=100}
      val () = check "SHA512 expand is prefix-stable"
        (okm512a = String.substring (okm512b, 0, 32))
      val () = checkInt "SHA512 expand length" (100, String.size okm512b)
      (* boundary: exactly 255*HashLen is allowed, one more raises *)
      val () = check "expand max length ok"
        (String.size (Kdf.Hkdf.expand Kdf.HmacSha256 {prk=prk, info="", len=255*32}) = 255*32)
      val () = checkRaises "expand over-length raises"
        (fn () => Kdf.Hkdf.expand Kdf.HmacSha256 {prk=prk, info="", len=255*32+1})
    in () end
end
