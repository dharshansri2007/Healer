with Interfaces; use Interfaces;

package Burn_Contracts with SPARK_Mode => On is
   Max_Block_Gas : constant Unsigned_64 := 30_000_000;
   Base_Gas      : constant Unsigned_64 := 16_800;
   Per_Tuple_Gas : constant Unsigned_64 := 20_000;
   Max_Tuples    : constant Unsigned_64 := 1_499;

   function Compute_Burn_Gas (Tuple_Count : Unsigned_64) return Unsigned_64
     with
       Pre  => Tuple_Count <= Max_Tuples,
       Post => Compute_Burn_Gas'Result <= Max_Block_Gas
               and then Compute_Burn_Gas'Result >= Base_Gas;

   function Next_Safe_Nonce (Max_Pending : Unsigned_64) return Unsigned_64
     with
       Pre  => Max_Pending < Unsigned_64'Last,
       Post => Next_Safe_Nonce'Result > Max_Pending;
end Burn_Contracts;
