module Main where

import Data.List (isInfixOf, tails)

countSub :: String -> String -> Int
countSub needle haystack =
  length [() | t <- tails haystack, take n t == needle]
  where n = length needle

main :: IO ()
main = do
  raw <- getContents
  let compact      = filter (`notElem` " \n\r\t") raw
      emptyContent = "\"content_validating_peps\":[]" `isInfixOf` compact
      persistent   = countSub "\"PersistentState\"" compact
      wildcards    = countSub "\"CrossDomainWildcard\"" compact
      breach       = emptyContent && (persistent > 0 || wildcards > 0)
      severity     = if breach then "high" else if persistent > 0 then "low" else "info"
      score        = if breach then "0.9" else if persistent > 0 then "0.25" else "0.0"
      summary      = if breach
                       then "Pure Haskell N-version check confirmed unvalidated persistent/wildcard cut breach."
                       else "Pure Haskell N-version check found no unvalidated persistent/wildcard cut breach."
  putStrLn $
    "{\"plugin_name\":\"haskell-cutcheck\",\"language\":\"haskell\",\"advisory_only\":true,"
    ++ "\"severity\":\"" ++ severity ++ "\",\"score\":" ++ score ++ ","
    ++ "\"summary\":\"" ++ summary ++ "\","
    ++ "\"details\":{\"empty_content_validating_peps\":" ++ (if emptyContent then "true" else "false")
    ++ ",\"persistent_count\":" ++ show persistent
    ++ ",\"wildcard_count\":" ++ show wildcards
    ++ ",\"independent_breach_confirmed\":" ++ (if breach then "true" else "false") ++ "}}"
