package body Burn_Contracts with SPARK_Mode => On is
   function Compute_Burn_Gas (Tuple_Count : Unsigned_64) return Unsigned_64 is
   begin
      return Base_Gas + Per_Tuple_Gas * Tuple_Count;
   end Compute_Burn_Gas;

   function Next_Safe_Nonce (Max_Pending : Unsigned_64) return Unsigned_64 is
   begin
      return Max_Pending + 1;
   end Next_Safe_Nonce;
end Burn_Contracts;
