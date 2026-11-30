module Main (main) where

import Test.Hspec (hspec)
import qualified ListDescriptorsHdSpec

main :: IO ()
main = hspec ListDescriptorsHdSpec.spec
