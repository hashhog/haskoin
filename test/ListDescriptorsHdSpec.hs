{-# LANGUAGE OverloadedStrings #-}

-- | nd-haskoin-listdescriptors-empty: a descriptor wallet created via
-- createwallet (or reloaded via loadwallet / restorewallet) must expose its
-- active HD descriptors from listdescriptors (public xpub/tpub when
-- private=false, private xprv/tprv when private=true), enforce Core's -13
-- unlock and -4 watch-only guards on private=true, and round-trip into
-- importdescriptors on another wallet.
--
-- Reference: bitcoin-core/src/wallet/rpc/backup.cpp listdescriptors.
module ListDescriptorsHdSpec (spec) where

import Test.Hspec
import Control.Exception (bracket)
import Control.Concurrent.STM (newTVarIO)
import Data.IORef (newIORef)
import Data.List (find, sort)
import qualified Data.Aeson as A
import qualified Data.Aeson.KeyMap as KM
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import qualified Data.Text as T
import qualified Data.Vector as V
import System.Directory (createDirectoryIfMissing, getTemporaryDirectory, removeDirectoryRecursive)
import System.FilePath ((</>))
import System.IO.Temp (createTempDirectory)

import Haskoin.Consensus (regtest, initHeaderChain)
import Haskoin.Storage (defaultDBConfig, withDB, newUTXOCache, defaultPruneConfig)
import Haskoin.Mempool (newMempool, defaultMempoolConfig)
import Haskoin.FeeEstimator (newFeeEstimator)
import Haskoin.Network
  ( startPeerManager, stopPeerManager, Message
  , defaultPeerManagerConfig, PeerManagerConfig(..) )
import Haskoin.TxOrphanage (emptyOrphanPool)
import Haskoin.Payjoin (defaultPayjoinConfig)
import Haskoin.Wallet
  ( WalletManager(..), WalletState(..), newWalletManager, getManagedWallet
  , getChangeAddress, parseDescriptor, deriveAddresses, addressToTextW )
import Haskoin.Rpc
  ( RpcServer(..), defaultRpcConfig, RpcConfig(..), handleBatchRequest )

liveNoopHandler :: a -> Message -> IO ()
liveNoopHandler _ _ = return ()

withWalletServer :: (RpcServer -> WalletManager -> FilePath -> IO ()) -> IO ()
withWalletServer action = do
  base <- getTemporaryDirectory
  createDirectoryIfMissing True base
  bracket
    (createTempDirectory base "haskoin-listdesc-")
    removeDirectoryRecursive $ \dir ->
    withDB (defaultDBConfig (dir </> "chainstate")) $ \db -> do
      hc    <- initHeaderChain regtest
      cache <- newUTXOCache db 1000
      mp    <- newMempool regtest cache defaultMempoolConfig 0 0 (\_ -> return 0)
      fe    <- newFeeEstimator
      wm    <- newWalletManager (dir </> "wallets") regtest
      let pmCfg = defaultPeerManagerConfig { pmcDataDir = dir, pmcDnsSeed = False }
      bracket (startPeerManager regtest pmCfg liveNoopHandler) stopPeerManager $ \pm -> do
        threadVar     <- newTVarIO Nothing
        mockTimeVar   <- newTVarIO Nothing
        pauseVar      <- newTVarIO False
        payjoinOffers <- newTVarIO Map.empty
        orphanRef     <- newIORef emptyOrphanPool
        assumeUtxoVar <- newIORef Nothing
        let cfg = defaultRpcConfig { rpcDataDir = dir }
            server = RpcServer
              { rsConfig = cfg, rsDB = db, rsHeaderChain = hc, rsPeerMgr = pm
              , rsMempool = mp, rsFeeEst = fe, rsUTXOCache = cache
              , rsNetwork = regtest, rsBlockStore = Nothing
              , rsThread = threadVar, rsMockTime = mockTimeVar
              , rsWalletMgr = Just wm, rsStartTime = 0
              , rsCookieFile = dir </> ".cookie", rsCookiePassword = T.empty
              , rsBlockSubmissionPaused = pauseVar, rsIndexMgr = Nothing
              , rsPruneConfig = defaultPruneConfig, rsAsmapData = BS.empty
              , rsPayjoinOffers = payjoinOffers, rsPayjoinConfig = defaultPayjoinConfig
              , rsOrphanPool = orphanRef, rsAssumeUtxo = assumeUtxoVar
              }
        action server wm dir

call :: RpcServer -> T.Text -> [A.Value] -> IO (A.Value, A.Value)
call server method ps = do
  let req = A.Object $ KM.fromList
        [ ("jsonrpc", A.String "1.0"), ("id", A.Number 1)
        , ("method", A.String method), ("params", A.Array (V.fromList ps)) ]
  resps <- handleBatchRequest server [req]
  resp <- case resps of
    [r] -> return r
    _   -> fail "expected one response"
  body <- maybe (fail "response is not JSON") return (A.decode (A.encode resp))
  case body of
    A.Object o -> return ( maybe A.Null id (KM.lookup "result" o)
                         , maybe A.Null id (KM.lookup "error" o) )
    other -> fail ("unexpected response: " ++ show other)

errCode :: A.Value -> Maybe Int
errCode (A.Object o) = case KM.lookup "code" o of
  Just (A.Number n) -> Just (round n)
  _ -> Nothing
errCode _ = Nothing

errMsg :: A.Value -> Maybe T.Text
errMsg (A.Object o) = case KM.lookup "message" o of
  Just (A.String t) -> Just t
  _ -> Nothing
errMsg _ = Nothing

getDescriptors :: A.Value -> Either String (T.Text, [KM.KeyMap A.Value])
getDescriptors (A.Object o) = do
  wname <- case KM.lookup "wallet_name" o of
    Just (A.String s) -> Right s
    other             -> Left ("missing/bad wallet_name: " ++ show other)
  arr <- case KM.lookup "descriptors" o of
    Just (A.Array v) -> Right (V.toList v)
    other            -> Left ("missing/bad descriptors: " ++ show other)
  objs <- mapM toObj arr
  Right (wname, objs)
  where
    toObj (A.Object m) = Right m
    toObj other        = Left ("descriptor entry not object: " ++ show other)
getDescriptors other = Left ("result not object: " ++ show other)

fieldText :: KM.Key -> KM.KeyMap A.Value -> Maybe T.Text
fieldText k m = case KM.lookup k m of
  Just (A.String t) -> Just t
  _                 -> Nothing

fieldBool :: KM.Key -> KM.KeyMap A.Value -> Maybe Bool
fieldBool k m = case KM.lookup k m of
  Just (A.Bool b) -> Just b
  _               -> Nothing

fieldInt :: KM.Key -> KM.KeyMap A.Value -> Maybe Int
fieldInt k m = case KM.lookup k m of
  Just (A.Number n) -> Just (round n)
  _                 -> Nothing

fieldRange :: KM.KeyMap A.Value -> Maybe (Int, Int)
fieldRange m = case KM.lookup "range" m of
  Just (A.Array v) | V.length v == 2 ->
    case (v V.! 0, v V.! 1) of
      (A.Number a, A.Number b) -> Just (round a, round b)
      _                        -> Nothing
  _ -> Nothing

findActiveDesc :: T.Text -> Bool -> [KM.KeyMap A.Value] -> Maybe (KM.KeyMap A.Value)
findActiveDesc prefix wantInternal = find $ \m ->
  fieldBool "active" m == Just True
  && fieldBool "internal" m == Just wantInternal
  && maybe False (prefix `T.isPrefixOf`) (fieldText "desc" m)

deriveAddrAt :: Int -> T.Text -> Either String T.Text
deriveAddrAt idx descText =
  case parseDescriptor descText of
    Left e -> Left ("parseDescriptor failed for " ++ T.unpack descText ++ ": " ++ show e)
    Right d ->
      case deriveAddresses d [idx] of
        (a:_) -> Right (addressToTextW regtest a)
        []    -> Left ("deriveAddresses returned [] for " ++ T.unpack descText)

deriveAddr0 :: T.Text -> Either String T.Text
deriveAddr0 = deriveAddrAt 0

spec :: Spec
spec = describe "listdescriptors: HD wallet descriptors and private-key guards" $ do

  it "createwallet_listdescriptors_public: returns active external/internal public descriptors matching getnewaddress" $
    withWalletServer $ \server wm _ -> do
      (_, ec) <- call server "createwallet" [A.String "w3"]
      ec `shouldBe` A.Null

      (res0, e0) <- call server "listdescriptors" []
      e0 `shouldBe` A.Null
      (wname, descs) <- either fail return (getDescriptors res0)
      wname `shouldBe` "w3"
      length descs `shouldBe` 8

      -- Sorted lexicographically by desc string (Core backup.cpp:541).
      let descTexts = [ t | m <- descs, Just t <- [fieldText "desc" m] ]
      length descTexts `shouldBe` 8
      descTexts `shouldBe` sort descTexts

      -- Every entry is public (tpub on regtest, never tprv/xprv), valid
      -- checksum, active, ranged [0, 19], next == 0, next_index == 0.
      mapM_ (\m -> do
        dText <- maybe (fail "missing desc") return (fieldText "desc" m)
        dText `shouldSatisfy` T.isInfixOf "#"
        dText `shouldSatisfy` T.isInfixOf "tpub"
        dText `shouldSatisfy` (not . T.isInfixOf "tprv")
        dText `shouldSatisfy` (not . T.isInfixOf "xprv")
        either (fail . show) (\_ -> return ()) (parseDescriptor dText)
        fieldBool "active" m `shouldBe` Just True
        fieldRange m `shouldBe` Just (0, 19)
        fieldInt "next" m `shouldBe` Just 0
        fieldInt "next_index" m `shouldBe` Just 0
        KM.member "timestamp" m `shouldBe` True
        ) descs

      -- Must have active external & internal descriptors for all 4 BIP types.
      wpkhExt <- maybe (fail "missing active external wpkh()") return
                   (findActiveDesc "wpkh(" False descs)
      wpkhInt <- maybe (fail "missing active internal wpkh()") return
                   (findActiveDesc "wpkh(" True descs)
      pkhExt  <- maybe (fail "missing active external pkh()") return
                   (findActiveDesc "pkh(" False descs)
      _ <- maybe (fail "missing active internal pkh()") return
             (findActiveDesc "pkh(" True descs)
      shExt   <- maybe (fail "missing active external sh(wpkh(") return
                   (findActiveDesc "sh(wpkh(" False descs)
      _ <- maybe (fail "missing active internal sh(wpkh(") return
             (findActiveDesc "sh(wpkh(" True descs)
      trExt   <- maybe (fail "missing active external tr(") return
                   (findActiveDesc "tr(" False descs)
      _ <- maybe (fail "missing active internal tr(") return
             (findActiveDesc "tr(" True descs)

      -- getnewaddress defaults to bech32 (wpkh) at index 0; public wpkh()
      -- descriptor must derive that exact address, and next/range advance.
      (A.String addr0, ea0) <- call server "getnewaddress" []
      ea0 `shouldBe` A.Null
      wpkhExtText <- maybe (fail "missing desc") return (fieldText "desc" wpkhExt)
      deriveAddrAt 0 wpkhExtText `shouldBe` Right addr0

      -- Legacy (pkh), p2sh-segwit (sh(wpkh)), and taproot (tr) at indices 1, 2, 3.
      (A.String addr1, ea1) <- call server "getnewaddress" [A.String "", A.String "legacy"]
      ea1 `shouldBe` A.Null
      pkhExtText <- maybe (fail "missing desc") return (fieldText "desc" pkhExt)
      deriveAddrAt 1 pkhExtText `shouldBe` Right addr1

      (A.String addr2, ea2) <- call server "getnewaddress" [A.String "", A.String "p2sh-segwit"]
      ea2 `shouldBe` A.Null
      shExtText <- maybe (fail "missing desc") return (fieldText "desc" shExt)
      deriveAddrAt 2 shExtText `shouldBe` Right addr2

      (A.String addr3, ea3) <- call server "getnewaddress" [A.String "", A.String "bech32m"]
      ea3 `shouldBe` A.Null
      trExtText <- maybe (fail "missing desc") return (fieldText "desc" trExt)
      deriveAddrAt 3 trExtText `shouldBe` Right addr3

      (res1, e1) <- call server "listdescriptors" [A.Bool False]
      e1 `shouldBe` A.Null
      (_, descs1) <- either fail return (getDescriptors res1)
      wpkhExt1 <- maybe (fail "missing external wpkh()") return
                    (findActiveDesc "wpkh(" False descs1)
      fieldInt "next" wpkhExt1 `shouldBe` Just 4
      fieldInt "next_index" wpkhExt1 `shouldBe` Just 4
      fieldRange wpkhExt1 `shouldBe` Just (0, 23)

      -- Change address matches internal wpkh() at index 0 and advances internal next.
      Just ws <- getManagedWallet wm "w3"
      chg0 <- getChangeAddress (wsWallet ws)
      wpkhIntText <- maybe (fail "missing desc") return (fieldText "desc" wpkhInt)
      deriveAddr0 wpkhIntText `shouldBe` Right (addressToTextW regtest chg0)

      (res2, e2) <- call server "listdescriptors" [A.Bool False]
      e2 `shouldBe` A.Null
      (_, descs2) <- either fail return (getDescriptors res2)
      wpkhInt2 <- maybe (fail "missing internal wpkh()") return
                    (findActiveDesc "wpkh(" True descs2)
      fieldInt "next" wpkhInt2 `shouldBe` Just 1
      fieldInt "next_index" wpkhInt2 `shouldBe` Just 1
      fieldRange wpkhInt2 `shouldBe` Just (0, 20)

      -- Non-boolean private parameter returns RPC_TYPE_ERROR (-3).
      (rBad, eBad) <- call server "listdescriptors" [A.String "true"]
      rBad `shouldBe` A.Null
      errCode eBad `shouldBe` Just (-3)

  it "createwallet_listdescriptors_private: returns tprv descriptors deriving the same addresses" $
    withWalletServer $ \server _ _ -> do
      (_, ec) <- call server "createwallet" [A.String "w3"]
      ec `shouldBe` A.Null
      (A.String addr0, ea) <- call server "getnewaddress" []
      ea `shouldBe` A.Null

      (res, e) <- call server "listdescriptors" [A.Bool True]
      e `shouldBe` A.Null
      (wname, descs) <- either fail return (getDescriptors res)
      wname `shouldBe` "w3"
      length descs `shouldBe` 8

      mapM_ (\m -> do
        dText <- maybe (fail "missing desc") return (fieldText "desc" m)
        dText `shouldSatisfy` T.isInfixOf "#"
        dText `shouldSatisfy` T.isInfixOf "tprv"
        either (fail . show) (\_ -> return ()) (parseDescriptor dText)
        ) descs

      wpkhExt <- maybe (fail "missing active external wpkh()") return
                   (findActiveDesc "wpkh(" False descs)
      dText <- maybe (fail "missing desc") return (fieldText "desc" wpkhExt)
      deriveAddr0 dText `shouldBe` Right addr0

  it "listdescriptors_private_roundtrip_importdescriptors: exported wpkh() imports into another wallet without leaking tprv on private=false" $
    withWalletServer $ \server _ _ -> do
      -- Create w3, derive A_ext, export private active external wpkh() descriptor.
      (_, e1) <- call server "createwallet" [A.String "w3"]
      e1 `shouldBe` A.Null
      (A.String aExt, e2) <- call server "getnewaddress" []
      e2 `shouldBe` A.Null
      (ldRes, e3) <- call server "listdescriptors" [A.Bool True]
      e3 `shouldBe` A.Null
      (_, descs) <- either fail return (getDescriptors ldRes)
      wpkhExt <- maybe (fail "no active external wpkh()") return
                   (findActiveDesc "wpkh(" False descs)
      dExt <- maybe (fail "missing desc") return (fieldText "desc" wpkhExt)

      -- Unload w3, create w2, import D_ext into w2.
      (_, e4) <- call server "unloadwallet" [A.String "w3"]
      e4 `shouldBe` A.Null
      (_, e5) <- call server "createwallet" [A.String "w2"]
      e5 `shouldBe` A.Null

      let reqObj = A.object
            [ "desc"      A..= dExt
            , "timestamp" A..= (0 :: Int)
            , "range"     A..= ([0, 20] :: [Int])
            , "active"    A..= False
            , "internal"  A..= False
            ]
      (impRes, e6) <- call server "importdescriptors" [A.Array (V.singleton reqObj)]
      e6 `shouldBe` A.Null
      case impRes of
        A.Array v | V.length v == 1 ->
          case v V.! 0 of
            A.Object o -> KM.lookup "success" o `shouldBe` Just (A.Bool True)
            other      -> fail ("unexpected import element: " ++ show other)
        other -> fail ("unexpected importdescriptors result: " ++ show other)

      -- w2 must now recognize A_ext as ismine.
      (aiRes, e7) <- call server "getaddressinfo" [A.String aExt]
      e7 `shouldBe` A.Null
      case aiRes of
        A.Object o -> KM.lookup "ismine" o `shouldBe` Just (A.Bool True)
        other      -> fail ("unexpected getaddressinfo result: " ++ show other)

      -- listdescriptors false on w2 must NOT leak tprv/xprv from the imported descriptor!
      (pubRes, e8) <- call server "listdescriptors" [A.Bool False]
      e8 `shouldBe` A.Null
      (_, pubDescs) <- either fail return (getDescriptors pubRes)
      length pubDescs `shouldBe` 9
      mapM_ (\m -> do
        t <- maybe (fail "missing desc") return (fieldText "desc" m)
        t `shouldSatisfy` (not . T.isInfixOf "tprv")
        t `shouldSatisfy` (not . T.isInfixOf "xprv")
        ) pubDescs

      -- listdescriptors true on w2 includes the imported private descriptor (active=false).
      (privRes, e9) <- call server "listdescriptors" [A.Bool True]
      e9 `shouldBe` A.Null
      (_, privDescs) <- either fail return (getDescriptors privRes)
      length privDescs `shouldBe` 9
      let importedEntry = find (\m -> fieldText "desc" m == Just dExt) privDescs
      case importedEntry of
        Nothing -> fail "imported descriptor missing from listdescriptors true"
        Just m  -> fieldBool "active" m `shouldBe` Just False

  it "listdescriptors_encrypted_wallet_guards: locked wallet allows false and refuses true with -13" $
    withWalletServer $ \server _ _ -> do
      (_, e1) <- call server "createwallet" [A.String "enc"]
      e1 `shouldBe` A.Null
      (_, e2) <- call server "encryptwallet" [A.String "correct horse"]
      e2 `shouldBe` A.Null

      -- Locked: private=false succeeds with public descriptors.
      (pubRes, ePub) <- call server "listdescriptors" [A.Bool False]
      ePub `shouldBe` A.Null
      (_, pubDescs) <- either fail return (getDescriptors pubRes)
      length pubDescs `shouldBe` 8

      -- Locked: private=true fails with -13 RPC_WALLET_UNLOCK_NEEDED.
      (rLocked, eLocked) <- call server "listdescriptors" [A.Bool True]
      rLocked `shouldBe` A.Null
      errCode eLocked `shouldBe` Just (-13)
      errMsg eLocked `shouldBe`
        Just "Error: Please enter the wallet passphrase with walletpassphrase first."

      -- Unlocked: private=true succeeds with tprv descriptors.
      (_, eUnlock) <- call server "walletpassphrase" [A.String "correct horse", A.Number 600]
      eUnlock `shouldBe` A.Null
      (privRes, ePriv) <- call server "listdescriptors" [A.Bool True]
      ePriv `shouldBe` A.Null
      (_, privDescs) <- either fail return (getDescriptors privRes)
      length privDescs `shouldBe` 8

      -- Re-locked: private=true refused with -13 again, private=false still succeeds.
      (_, eLock) <- call server "walletlock" []
      eLock `shouldBe` A.Null
      (_, eLocked2) <- call server "listdescriptors" [A.Bool True]
      errCode eLocked2 `shouldBe` Just (-13)
      (_, ePub2) <- call server "listdescriptors" []
      ePub2 `shouldBe` A.Null

  it "listdescriptors_watchonly_and_blank_wallets: watch-only refuses private=true with -4; blank stays empty across reload and restore" $
    withWalletServer $ \server _ dir -> do
      -- Watch-only wallet (disable_private_keys=true)
      (_, e1) <- call server "createwallet" [A.String "wo", A.Bool True]
      e1 `shouldBe` A.Null
      (woPub, eWoPub) <- call server "listdescriptors" [A.Bool False]
      eWoPub `shouldBe` A.Null
      (_, woDescs) <- either fail return (getDescriptors woPub)
      woDescs `shouldBe` []

      (woPriv, eWoPriv) <- call server "listdescriptors" [A.Bool True]
      woPriv `shouldBe` A.Null
      errCode eWoPriv `shouldBe` Just (-4)
      errMsg eWoPriv `shouldBe`
        Just "Can't get private descriptor string for watch-only wallets"

      -- Blank wallet (disable_private_keys=false, blank=true)
      (_, e2) <- call server "unloadwallet" [A.String "wo"]
      e2 `shouldBe` A.Null
      (_, e3) <- call server "createwallet" [A.String "bl", A.Bool False, A.Bool True]
      e3 `shouldBe` A.Null
      (blPub, eBlPub) <- call server "listdescriptors" [A.Bool False]
      eBlPub `shouldBe` A.Null
      (_, blDescs) <- either fail return (getDescriptors blPub)
      blDescs `shouldBe` []
      (blPriv, eBlPriv) <- call server "listdescriptors" [A.Bool True]
      eBlPriv `shouldBe` A.Null
      (_, blPrivDescs) <- either fail return (getDescriptors blPriv)
      blPrivDescs `shouldBe` []

      -- Blank flag must survive backupwallet, unloadwallet + loadwallet, and restorewallet.
      let blBackup = dir </> "bl.dat"
      (_, eBlBk) <- call server "backupwallet" [A.String (T.pack blBackup)]
      eBlBk `shouldBe` A.Null
      (_, eBlUn) <- call server "unloadwallet" [A.String "bl"]
      eBlUn `shouldBe` A.Null
      (_, eBlLd) <- call server "loadwallet" [A.String "bl"]
      eBlLd `shouldBe` A.Null

      (blPubL, eBlPubL) <- call server "listdescriptors" [A.Bool False]
      eBlPubL `shouldBe` A.Null
      (_, blDescsL) <- either fail return (getDescriptors blPubL)
      blDescsL `shouldBe` []
      (blPrivL, eBlPrivL) <- call server "listdescriptors" [A.Bool True]
      eBlPrivL `shouldBe` A.Null
      (_, blPrivDescsL) <- either fail return (getDescriptors blPrivL)
      blPrivDescsL `shouldBe` []

      (_, eBlUn2) <- call server "unloadwallet" [A.String "bl"]
      eBlUn2 `shouldBe` A.Null
      (_, eBlRest) <- call server "restorewallet" [A.String "bl-restored", A.String (T.pack blBackup)]
      eBlRest `shouldBe` A.Null

      (blPubR, eBlPubR) <- call server "listdescriptors" [A.Bool False]
      eBlPubR `shouldBe` A.Null
      (_, blDescsR) <- either fail return (getDescriptors blPubR)
      blDescsR `shouldBe` []
      (blPrivR, eBlPrivR) <- call server "listdescriptors" [A.Bool True]
      eBlPrivR `shouldBe` A.Null
      (_, blPrivDescsR) <- either fail return (getDescriptors blPrivR)
      blPrivDescsR `shouldBe` []

      -- Encrypted blank wallet also preserves both encryption and blank=true on reload.
      (_, eBlEnc) <- call server "encryptwallet" [A.String "blank pass"]
      eBlEnc `shouldBe` A.Null
      (_, eBlUn3) <- call server "unloadwallet" [A.String "bl-restored"]
      eBlUn3 `shouldBe` A.Null
      (_, eBlLd3) <- call server "loadwallet" [A.String "bl-restored"]
      eBlLd3 `shouldBe` A.Null
      (blPubEnc, eBlPubEnc) <- call server "listdescriptors" [A.Bool False]
      eBlPubEnc `shouldBe` A.Null
      (_, blDescsEnc) <- either fail return (getDescriptors blPubEnc)
      blDescsEnc `shouldBe` []
      (_, eBlLocked) <- call server "listdescriptors" [A.Bool True]
      errCode eBlLocked `shouldBe` Just (-13)
      (_, eBlUnlock) <- call server "walletpassphrase" [A.String "blank pass", A.Number 600]
      eBlUnlock `shouldBe` A.Null
      (blPrivEnc, eBlPrivEnc) <- call server "listdescriptors" [A.Bool True]
      eBlPrivEnc `shouldBe` A.Null
      (_, blPrivDescsEnc) <- either fail return (getDescriptors blPrivEnc)
      blPrivDescsEnc `shouldBe` []

  it "listdescriptors_watchonly_survives_loadwallet_and_restorewallet: watch-only wallet keeps empty HD set and -4 private=true guard across loadwallet and restorewallet" $
    withWalletServer $ \server _ dir -> do
      -- Grab a valid public wpkh() descriptor from a throwaway HD wallet for watch-only import check.
      (_, eSrc) <- call server "createwallet" [A.String "src"]
      eSrc `shouldBe` A.Null
      (srcRes, eSrcLd) <- call server "listdescriptors" [A.Bool False]
      eSrcLd `shouldBe` A.Null
      (_, srcDescs) <- either fail return (getDescriptors srcRes)
      srcWpkh <- maybe (fail "missing external wpkh()") return
                   (findActiveDesc "wpkh(" False srcDescs)
      pubWpkhDesc <- maybe (fail "missing desc") return (fieldText "desc" srcWpkh)
      (_, eSrcUn) <- call server "unloadwallet" [A.String "src"]
      eSrcUn `shouldBe` A.Null

      -- Create watch-only wallet (disable_private_keys=true).
      (_, e1) <- call server "createwallet" [A.String "wo-persist", A.Bool True]
      e1 `shouldBe` A.Null
      let checkPrivateKeysDisabled = do
            (wi, eWi) <- call server "getwalletinfo" []
            eWi `shouldBe` A.Null
            case wi of
              A.Object o -> KM.lookup "private_keys_enabled" o `shouldBe` Just (A.Bool False)
              other      -> fail ("unexpected getwalletinfo: " ++ show other)
          checkWatchOnlyGuards = do
            (privR, ePriv) <- call server "listdescriptors" [A.Bool True]
            privR `shouldBe` A.Null
            errCode ePriv `shouldBe` Just (-4)
            errMsg ePriv `shouldBe`
              Just "Can't get private descriptor string for watch-only wallets"
            (pubR, ePub) <- call server "listdescriptors" [A.Bool False]
            ePub `shouldBe` A.Null
            (_, pubDs) <- either fail return (getDescriptors pubR)
            pubDs `shouldBe` []
            checkPrivateKeysDisabled

      checkWatchOnlyGuards

      let woBackup = dir </> "wo.dat"
      (_, eBk) <- call server "backupwallet" [A.String (T.pack woBackup)]
      eBk `shouldBe` A.Null
      (_, eUn1) <- call server "unloadwallet" [A.String "wo-persist"]
      eUn1 `shouldBe` A.Null

      -- loadwallet must preserve disable_private_keys (empty HD set + -4 on private=true).
      (_, eLd) <- call server "loadwallet" [A.String "wo-persist"]
      eLd `shouldBe` A.Null
      checkWatchOnlyGuards

      -- restorewallet must also preserve disable_private_keys.
      (_, eUn2) <- call server "unloadwallet" [A.String "wo-persist"]
      eUn2 `shouldBe` A.Null
      (_, eRest) <- call server "restorewallet" [A.String "wo-restored", A.String (T.pack woBackup)]
      eRest `shouldBe` A.Null
      checkWatchOnlyGuards

      -- Watch-only public descriptor import still works on the restored wallet,
      -- and private=true still refuses with -4 instead of leaking tprv keys.
      let impObj = A.object
            [ "desc"      A..= pubWpkhDesc
            , "timestamp" A..= A.String "now"
            , "range"     A..= ([0, 5] :: [Int])
            , "active"    A..= True
            , "internal"  A..= False
            ]
      (impRes, eImp) <- call server "importdescriptors" [A.Array (V.singleton impObj)]
      eImp `shouldBe` A.Null
      case impRes of
        A.Array v | V.length v == 1 ->
          case v V.! 0 of
            A.Object o -> KM.lookup "success" o `shouldBe` Just (A.Bool True)
            other      -> fail ("unexpected import element: " ++ show other)
        other -> fail ("unexpected importdescriptors result: " ++ show other)
      (pubAfter, ePubAfter) <- call server "listdescriptors" [A.Bool False]
      ePubAfter `shouldBe` A.Null
      (_, pubAfterDescs) <- either fail return (getDescriptors pubAfter)
      [ t | m <- pubAfterDescs, Just t <- [fieldText "desc" m] ] `shouldBe` [pubWpkhDesc]
      (privAfter, ePrivAfter) <- call server "listdescriptors" [A.Bool True]
      privAfter `shouldBe` A.Null
      errCode ePrivAfter `shouldBe` Just (-4)

  it "listdescriptors_survives_loadwallet_and_restorewallet: descriptors match before and after reload/restore" $
    withWalletServer $ \server _ dir -> do
      (_, e1) <- call server "createwallet" [A.String "w1"]
      e1 `shouldBe` A.Null
      (pub0, ep0) <- call server "listdescriptors" [A.Bool False]
      ep0 `shouldBe` A.Null
      (_, pubD0) <- either fail return (getDescriptors pub0)
      let pubTexts0 = [ t | m <- pubD0, Just t <- [fieldText "desc" m] ]
      length pubTexts0 `shouldBe` 8

      (priv0, er0) <- call server "listdescriptors" [A.Bool True]
      er0 `shouldBe` A.Null
      (_, privD0) <- either fail return (getDescriptors priv0)
      let privTexts0 = [ t | m <- privD0, Just t <- [fieldText "desc" m] ]
      length privTexts0 `shouldBe` 8

      let backup = dir </> "w1.dat"
      (_, eb) <- call server "backupwallet" [A.String (T.pack backup)]
      eb `shouldBe` A.Null
      (_, eu) <- call server "unloadwallet" [A.String "w1"]
      eu `shouldBe` A.Null

      -- loadwallet preserves exact descriptors
      (_, el) <- call server "loadwallet" [A.String "w1"]
      el `shouldBe` A.Null
      (pubL, epl) <- call server "listdescriptors" [A.Bool False]
      epl `shouldBe` A.Null
      (_, pubDL) <- either fail return (getDescriptors pubL)
      [ t | m <- pubDL, Just t <- [fieldText "desc" m] ] `shouldBe` pubTexts0

      (privL, erl) <- call server "listdescriptors" [A.Bool True]
      erl `shouldBe` A.Null
      (_, privDL) <- either fail return (getDescriptors privL)
      [ t | m <- privDL, Just t <- [fieldText "desc" m] ] `shouldBe` privTexts0

      -- restorewallet preserves exact descriptors
      (_, eu2) <- call server "unloadwallet" [A.String "w1"]
      eu2 `shouldBe` A.Null
      (_, erest) <- call server "restorewallet" [A.String "w1-restored", A.String (T.pack backup)]
      erest `shouldBe` A.Null
      (pubR, epr) <- call server "listdescriptors" [A.Bool False]
      epr `shouldBe` A.Null
      (_, pubDR) <- either fail return (getDescriptors pubR)
      [ t | m <- pubDR, Just t <- [fieldText "desc" m] ] `shouldBe` pubTexts0

      (privR, err) <- call server "listdescriptors" [A.Bool True]
      err `shouldBe` A.Null
      (_, privDR) <- either fail return (getDescriptors privR)
      [ t | m <- privDR, Just t <- [fieldText "desc" m] ] `shouldBe` privTexts0
