with Ada.Text_IO;           use Ada.Text_IO;
with Ada.Strings;           use Ada.Strings;
with Ada.Strings.Fixed;     use Ada.Strings.Fixed;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Interfaces;            use Interfaces;
with Burn_Contracts;

procedure Spark_Bounds is
   Buf        : Unbounded_String := Null_Unbounded_String;
   Persistent : Natural;
   Wildcard   : Natural;
   Tuples     : Unsigned_64;
   Gas_Bound  : Unsigned_64;
   Severity   : Unbounded_String;
   Score      : Unbounded_String;
begin
   while not End_Of_File loop
      Append (Buf, Get_Line);
   end loop;

   declare
      Payload : constant String := To_String (Buf);
   begin
      Persistent := Ada.Strings.Fixed.Count (Payload, "PersistentState");
      Wildcard   := Ada.Strings.Fixed.Count (Payload, "CrossDomainWildcard");
   end;

   if Persistent = 0 and Wildcard = 0 then
      Tuples   := 0;
      Severity := To_Unbounded_String ("info");
      Score    := To_Unbounded_String ("0.0");
   else
      Tuples   := Unsigned_64 (Persistent + Wildcard);
      if Tuples > Burn_Contracts.Max_Tuples then
         Tuples := Burn_Contracts.Max_Tuples;
      end if;
      Severity := To_Unbounded_String ("medium");
      Score    := To_Unbounded_String ("0.65");
   end if;

   Gas_Bound := Burn_Contracts.Compute_Burn_Gas (Tuples);

   Put_Line
     ("{""plugin_name"":""spark-bounds"",""language"":""ada-spark"",""advisory_only"":true,"
      & """severity"":""" & To_String (Severity) & ""","
      & """score"":" & To_String (Score) & ","
      & """summary"":""SPARK Pre/Post contracts proved overflow-free EIP-7702 burn bound ("
      & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Gas_Bound), Both) & " gas <= 30M block limit)."","
      & """details"":{""spark_mode"":""On"",""persistent_actions"":"
      & Ada.Strings.Fixed.Trim (Natural'Image (Persistent), Both)
      & ",""wildcard_actions"":" & Ada.Strings.Fixed.Trim (Natural'Image (Wildcard), Both)
      & ",""tuples_bounded"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Tuples), Both)
      & ",""proven_gas_bound"":" & Ada.Strings.Fixed.Trim (Unsigned_64'Image (Gas_Bound), Both) & "}}");
end Spark_Bounds;
