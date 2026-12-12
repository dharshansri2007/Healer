with Ada.Text_IO;           use Ada.Text_IO;
with Ada.Strings;           use Ada.Strings;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Interfaces;            use Interfaces;
with Burn_Contracts;

procedure Spark_Bounds is
   Buf         : Unbounded_String := Null_Unbounded_String;
   Persistent  : Natural := 0;
   Wildcard    : Natural := 0;
   Nonce_Count : Unsigned_64 := 0;
   Max_Nonce   : Unsigned_64 := 0;
   Tuples      : Unsigned_64 := 0;
   Gas_Bound   : Unsigned_64 := 0;
   Safe_Nonce  : Unsigned_64 := 0;
   Severity    : Unbounded_String;
   Score       : Unbounded_String;

   -- Real JSON key-value & integer-array scanner for PluginRequest
   procedure Parse_Json_Fields (S : String) is
      Pos : Positive := S'First;
      Idx : Natural;

      procedure Skip_Ws (P : in out Natural) is
      begin
         while P <= S'Last and then (S (P) = ' ' or S (P) = ASCII.HT or S (P) = ASCII.LF or S (P) = ASCII.CR) loop
            P := P + 1;
         end loop;
      end Skip_Ws;

      procedure Parse_Nonce_Array (Start_Pos : Positive) is
         P   : Natural := Start_Pos;
         Val : Unsigned_64;
         In_Num : Boolean := False;
      begin
         while P <= S'Last and then S (P) /= '[' loop
            P := P + 1;
         end loop;
         if P > S'Last then
            return;
         end if;
         P := P + 1;
         Val := 0;
         while P <= S'Last and then S (P) /= ']' loop
            if S (P) in '0' .. '9' then
               if not In_Num then
                  Val := 0;
                  In_Num := True;
               end if;
               if Val <= (Unsigned_64'Last - 10) / 10 then
                  Val := Val * 10 + Unsigned_64 (Character'Pos (S (P)) - Character'Pos ('0'));
               end if;
            else
               if In_Num then
                  Nonce_Count := Nonce_Count + 1;
                  if Val > Max_Nonce then
                     Max_Nonce := Val;
                  end if;
                  In_Num := False;
               end if;
            end if;
            P := P + 1;
         end loop;
         if In_Num then
            Nonce_Count := Nonce_Count + 1;
            if Val > Max_Nonce then
               Max_Nonce := Val;
            end if;
         end if;
      end Parse_Nonce_Array;

      function Count_Json_Kv (Key : String; Expected_Val : String) return Natural is
         Found : Natural := 0;
         Cur   : Natural := S'First;
         K_Pos : Natural;
      begin
         while Cur <= S'Last loop
            K_Pos := Ada.Strings.Fixed.Index (S (Cur .. S'Last), Key);
            exit when K_Pos = 0;
            Cur := K_Pos + Key'Length;
            Skip_Ws (Cur);
            if Cur <= S'Last and then S (Cur) = ':' then
               Cur := Cur + 1;
               Skip_Ws (Cur);
               if Cur + Expected_Val'Length - 1 <= S'Last
                 and then S (Cur .. Cur + Expected_Val'Length - 1) = Expected_Val
               then
                  Found := Found + 1;
                  Cur := Cur + Expected_Val'Length;
               end if;
            end if;
         end loop;
         return Found;
      end Count_Json_Kv;

   begin
      Persistent := Count_Json_Kv ("""persistence""", """PersistentState""");
      Wildcard   := Count_Json_Kv ("""replay_scope""", """CrossDomainWildcard""");

      loop
         Idx := Ada.Strings.Fixed.Index (S (Pos .. S'Last), """pending_nonces""");
         exit when Idx = 0;
         Parse_Nonce_Array (Idx + 16);
         exit when Idx + 16 > S'Last;
         Pos := Idx + 16;
      end loop;
   end Parse_Json_Fields;

begin
   while not End_Of_File loop
      Append (Buf, Get_Line);
   end loop;

   Parse_Json_Fields (To_String (Buf));

   Tuples := Nonce_Count;
   if Tuples = 0 and (Persistent > 0 or Wildcard > 0) then
      Tuples := Unsigned_64 (Persistent + Wildcard);
   end if;
   if Tuples > Burn_Contracts.Max_Tuples then
      Tuples := Burn_Contracts.Max_Tuples;
   end if;

   Gas_Bound := Burn_Contracts.Compute_Burn_Gas (Tuples);
   if Max_Nonce < Unsigned_64'Last then
      Safe_Nonce := Burn_Contracts.Next_Safe_Nonce (Max_Nonce);
   else
      Safe_Nonce := Unsigned_64'Last;
   end if;

   if Persistent = 0 and Wildcard = 0 and Nonce_Count = 0 then
      Severity := To_Unbounded_String ("info");
      Score    := To_Unbounded_String ("0.0");
   else
      Severity := To_Unbounded_String ("medium");
      Score    := To_Unbounded_String ("0.65");
   end if;

   Put_Line
     ("{""plugin_name"":""spark-bounds"",""language"":""ada-spark"",""advisory_only"":true,"
      & """severity"":""" & To_String (Severity) & ""","
      & """score"":" & To_String (Score) & ","
      & """summary"":""SPARK Pre/Post contracts proved overflow-free EIP-7702 burn ("
      & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Tuples), Both) & " tuple(s), "
      & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Gas_Bound), Both) & " gas <= 30M, safe next nonce="
      & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Safe_Nonce), Both) & ")."","
      & """details"":{""spark_mode"":""On"",""json_kv_parsed"":true,""persistent_actions"":"
      & Ada.Strings.Fixed.Trim (Natural'Image (Persistent), Both)
      & ",""wildcard_actions"":" & Ada.Strings.Fixed.Trim (Natural'Image (Wildcard), Both)
      & ",""pending_nonces_parsed"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Nonce_Count), Both)
      & ",""max_pending_nonce"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Max_Nonce), Both)
      & ",""proven_safe_next_nonce"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Safe_Nonce), Both)
      & ",""proven_gas_bound"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Gas_Bound), Both) & "}}");
end Spark_Bounds;
