module Main where

import Data.Char (isDigit, isSpace)
import Data.List (foldl')
import Data.Maybe (fromMaybe)
import qualified Data.Map.Strict as M
import qualified Data.Set as S

data JVal
  = JNull
  | JBool Bool
  | JNum Double
  | JStr String
  | JArr [JVal]
  | JObj (M.Map String JVal)
  deriving (Show)

skipWs :: String -> String
skipWs = dropWhile isSpace

parseVal :: String -> Maybe (JVal, String)
parseVal s = case skipWs s of
  []        -> Nothing
  ('{':cs)  -> parseObj cs M.empty
  ('[':cs)  -> parseArr cs []
  ('"':cs)  -> do (str, rest) <- parseStr cs ""; Just (JStr str, rest)
  ('t':'r':'u':'e':cs)     -> Just (JBool True, cs)
  ('f':'a':'l':'s':'e':cs) -> Just (JBool False, cs)
  ('n':'u':'l':'l':cs)     -> Just (JNull, cs)
  cs@(c:_) | c == '-' || isDigit c ->
    let (numStr, rest) = span (\ch -> isDigit ch || ch `elem` "-+.eE") cs
    in Just (JNum (read numStr), rest)
  _ -> Nothing

parseStr :: String -> String -> Maybe (String, String)
parseStr [] _ = Nothing
parseStr ('"':cs) acc = Just (reverse acc, cs)
parseStr ('\\':c:cs) acc =
  let ch = case c of
        'n'  -> '\n'
        'r'  -> '\r'
        't'  -> '\t'
        '"'  -> '"'
        '\\' -> '\\'
        _    -> c
  in parseStr cs (ch : acc)
parseStr (c:cs) acc = parseStr cs (c : acc)

parseArr :: String -> [JVal] -> Maybe (JVal, String)
parseArr s acc = case skipWs s of
  (']':cs) -> Just (JArr (reverse acc), cs)
  cs -> do
    (v, r1) <- parseVal cs
    case skipWs r1 of
      (',':r2) -> parseArr r2 (v : acc)
      (']':r2) -> Just (JArr (reverse (v : acc)), r2)
      _        -> Nothing

parseObj :: String -> M.Map String JVal -> Maybe (JVal, String)
parseObj s acc = case skipWs s of
  ('}':cs) -> Just (JObj acc, cs)
  ('"':cs) -> do
    (k, r1) <- parseStr cs ""
    case skipWs r1 of
      (':':r2) -> do
        (v, r3) <- parseVal r2
        let acc' = M.insert k v acc
        case skipWs r3 of
          (',':r4) -> parseObj r4 acc'
          ('}':r4) -> Just (JObj acc', r4)
          _        -> Nothing
      _ -> Nothing
  _ -> Nothing

lookupObj :: String -> JVal -> Maybe JVal
lookupObj k (JObj m) = M.lookup k m
lookupObj _ _        = Nothing

asStrings :: Maybe JVal -> [String]
asStrings (Just (JArr xs)) = [s | JStr s <- xs]
asStrings _                = []

asEdges :: Maybe JVal -> [(String, String)]
asEdges (Just (JArr xs)) = [(u, v) | JArr [JStr u, JStr v] <- xs]
asEdges _                = []

buildAdj :: [(String, String)] -> M.Map String [String]
buildAdj = foldl' (\m (u, v) -> M.insertWith (++) u [v] m) M.empty

-- Independent BFS Dual-Cut reachability verifier
reachesWithout :: M.Map String [String] -> [String] -> S.Set String -> S.Set String -> Bool
reachesWithout adj starts sinks blocked = go initialQueue initialSeen
  where
    validStarts  = filter (`S.notMember` blocked) starts
    initialQueue = validStarts
    initialSeen  = S.fromList validStarts
    go [] _ = False
    go (u:qs) seen
      | u `S.member` sinks = True
      | otherwise =
          let nexts = [v | v <- M.findWithDefault [] u adj
                         , v `S.notMember` blocked
                         , v `S.notMember` seen]
          in go (qs ++ nexts) (foldl' (flip S.insert) seen nexts)

countActions :: [JVal] -> (Int, Int, Int)
countActions = foldl' step (0, 0, 0)
  where
    step (p, w, n) act =
      let payload = fromMaybe JNull (lookupObj "payload" act)
          isPers  = case lookupObj "persistence" payload of
                      Just (JStr "PersistentState") -> 1
                      _ -> 0
          isWild  = case lookupObj "replay_scope" payload of
                      Just (JStr "CrossDomainWildcard") -> 1
                      _ -> 0
          nonces  = case lookupObj "pending_nonces" act of
                      Just (JArr xs) -> length xs
                      _ -> 0
      in (p + isPers, w + isWild, n + nonces)

boolJson :: Bool -> String
boolJson True  = "true"
boolJson False = "false"

main :: IO ()
main = do
  raw <- getContents
  case parseVal raw of
    Nothing ->
      putStrLn "{\"plugin_name\":\"haskell-cutcheck\",\"language\":\"haskell\",\"advisory_only\":true,\"severity\":\"high\",\"score\":1.0,\"summary\":\"Haskell JSON parser rejected malformed PluginRequest (fail-closed).\",\"details\":{\"parse_error\":true}}"
    Just (root, _) -> do
      let graph = fromMaybe JNull (lookupObj "graph" root)
          untrusted   = asStrings (lookupObj "untrusted_callers" graph)
          pepGates    = S.fromList (asStrings (lookupObj "pep_gates" graph))
          contentPeps = S.fromList (asStrings (lookupObj "content_validating_peps" graph))
          sinks       = S.fromList (asStrings (lookupObj "sign_sinks" graph))
          ctrlEdges   = asEdges (lookupObj "control_edges" graph)
          writeEdges  = asEdges (lookupObj "write_edges" graph)
          readEdges   = asEdges (lookupObj "read_edges" graph)
          adjCtrl     = buildAdj ctrlEdges
          adjAll      = buildAdj (ctrlEdges ++ writeEdges ++ readEdges)
          ctrlBypass  = reachesWithout adjCtrl untrusted sinks pepGates
          payBypass   = reachesWithout adjAll untrusted sinks contentPeps
          actions     = case lookupObj "candidate_actions" root of
                          Just (JArr xs) -> xs
                          _ -> []
          (persCnt, wildCnt, nonceCnt) = countActions actions
          breach      = ctrlBypass || payBypass
          severity    = if breach && (persCnt > 0 || wildCnt > 0) then "critical"
                        else if breach then "high"
                        else if persCnt > 0 then "medium"
                        else "info"
          score       = if breach && (persCnt > 0 || wildCnt > 0) then "0.95"
                        else if breach then "0.8"
                        else if persCnt > 0 then "0.4"
                        else "0.0"
          summary     = if breach
                        then "Independent Haskell AST+BFS Dual-Cut confirmed graph bypass (control="
                             ++ boolJson ctrlBypass ++ ", payload=" ++ boolJson payBypass ++ ")."
                        else "Independent Haskell AST+BFS Dual-Cut verified all untrusted paths are cut by content PEPs."
      putStrLn $
        "{\"plugin_name\":\"haskell-cutcheck\",\"language\":\"haskell\",\"advisory_only\":true,"
        ++ "\"severity\":\"" ++ severity ++ "\",\"score\":" ++ score ++ ","
        ++ "\"summary\":\"" ++ summary ++ "\","
        ++ "\"details\":{\"ast_parsed\":true,\"control_cut_bypass\":" ++ boolJson ctrlBypass
        ++ ",\"payload_cut_bypass\":" ++ boolJson payBypass
        ++ ",\"persistent_actions\":" ++ show persCnt
        ++ ",\"wildcard_actions\":" ++ show wildCnt
        ++ ",\"pending_nonces_total\":" ++ show nonceCnt ++ "}}"
