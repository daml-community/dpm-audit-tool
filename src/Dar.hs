-- | Reading a DAR file.
module Dar
  ( readDar
  ) where

import Audit (Dar (..), MainPackage (..))
import Control.Exception (throwIO)
import Crypto.Hash (SHA256, hash)
import qualified Crypto.Hash as Hash
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.Text as Text
import DAR.Inspect (DarInspection (..), DarPackage (..), inspectDar)
import System.FilePath (takeBaseName)
import Types.Shared (DarDigest (..), Sha256 (..))

-- | The digest and the main package of a DAR file. The main package comes
-- from the output of @dpm damlc inspect-dar@. Throws a
-- 'DAR.Inspect.InspectError'.
readDar :: FilePath -> FilePath -> IO Dar
readDar dpmBinary darPath = do
  inspection <- either throwIO pure =<< inspectDar dpmBinary darPath
  content <- ByteString.readFile darPath
  let package = inspection.mainPackage
  pure
    Dar
      { digest = DarDigest (sha256Of content)
      , mainPackage = MainPackage {qualifiedPackageId = Text.pack (takeBaseName package.path), name = package.name, version = package.version}
      }

-- | The digest of the bytes in the form @sha256:<hex>@, the digest the
-- registry addresses the DAR by.
sha256Of :: ByteString -> Sha256
sha256Of bytes = Sha256 ("sha256:" <> Text.pack (show (hash bytes :: Hash.Digest SHA256)))
