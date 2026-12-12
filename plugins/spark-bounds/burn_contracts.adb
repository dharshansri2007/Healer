package body Burn_Contracts with SPARK_Mode => On is
   function Compute_Burn_Gas (Tuple_Count : Unsigned_64) return Unsigned_64 is
   begin
      return Base_Gas + Per_Tuple_Gas * Tuple_Count;
   end Compute_Burn_Gas;
end Burn_Contracts;
