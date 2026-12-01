{-# LANGUAGE UndecidableInstances #-}

module Types.Shared where

import Data.Aeson
import GHC.Generics (Generic, Rep)
import Data.Text (Text)
import qualified Data.Text as Text
import Data.Time (UTCTime)
import Data.Char (isAsciiLower, isAsciiUpper, isDigit)
import Control.Monad (guard)

-- | A package name in the format that damlc accepts in @daml.yaml@: one or
-- more segments separated by @-@. Each segment is an ASCII letter followed by
-- zero or more ASCII letters and digits. The Daml-LF limit of 255 characters
-- applies to the full name.
newtype PackageName = PackageName Text
  deriving stock (Eq, Ord, Show)

instance FromJSON PackageName where
  parseJSON = withText "PackageName" $ \text ->
    maybe (fail ("invalid package name: " <> Text.unpack text)) pure (parsePackageName text)

parsePackageName :: Text -> Maybe PackageName
parsePackageName text =
  let isAsciiLetter character = isAsciiUpper character || isAsciiLower character
      isValidSegment segment = case Text.uncons segment of
        Just (firstCharacter, otherCharacters) ->
          isAsciiLetter firstCharacter
            && Text.all (\character -> isAsciiLetter character || isDigit character) otherCharacters
        Nothing -> False
  in if Text.length text <= 255 && all isValidSegment (Text.splitOn "-" text)
     then Just (PackageName text)
     else Nothing

-- | The provider of a package, and the name of an identity of the identity
-- repository: publishers and auditors are both identities.
newtype ProviderId = ProviderId Text
  deriving stock (Eq, Ord, Show)

instance FromJSON ProviderId where
  parseJSON = withText "ProviderId" $ \text ->
    maybe (fail ("invalid provider: " <> Text.unpack text)) pure (parseProviderId text)

-- | A 'ProviderId' if the text is a path component of an OCI repository name,
-- in the grammar of the OCI distribution specification:
-- @[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*@. The provider is a component of the OCI
-- repository name of each of its DARs.
parseProviderId :: Text -> Maybe ProviderId
parseProviderId text =
  ProviderId text <$ guard isRepositoryNameComponent
  where
    isLowerAlphanumeric character = isAsciiLower character || isDigit character
    runs = Text.groupBy (\left right -> isLowerAlphanumeric left == isLowerAlphanumeric right) text
    isAlphanumericRun = Text.all isLowerAlphanumeric
    isSeparatorRun characterRun = characterRun `elem` [".", "_", "__"] || Text.all (== '-') characterRun
    isRepositoryNameComponent = case (runs, reverse runs) of
      (firstRun : _, lastRun : _) ->
        isAlphanumericRun firstRun
          && isAlphanumericRun lastRun
          && all (\characterRun -> isAlphanumericRun characterRun || isSeparatorRun characterRun) runs
      _ -> False

-- | A Daml-LF package id: the SHA-256 of the DALF's @ArchivePayload@ bytes, in
-- lowercase hexadecimal, as @damlc inspect-dar@ writes it.
newtype PackageId = PackageId Text
  deriving stock (Eq, Ord, Show)
  deriving newtype (FromJSON, FromJSONKey)

renderPackageId :: PackageId -> Text
renderPackageId (PackageId text) = text

jsonOptions :: Options
jsonOptions =
  defaultOptions
    { fieldLabelModifier = camelTo2 '-'
    , rejectUnknownFields = True
    , omitNothingFields = True
    }

-- | The generic aeson decoding with 'jsonOptions', for
-- @deriving (FromJSON) via WithJsonOptions T@.
newtype WithJsonOptions a = WithJsonOptions a

instance (Generic a, GFromJSON Zero (Rep a)) => FromJSON (WithJsonOptions a) where
  parseJSON = fmap WithJsonOptions . genericParseJSON jsonOptions

-- Crypto types

-- | An ASCII-armored OpenPGP public key block, as @gpg --export --armor@
-- writes it and as @identities\/\<id\>\/\<FINGERPRINT\>\/key.asc@ holds it in
-- the identity repository.
--
-- The value is the armored text, not a parsed key: gpg parses the key (see
-- 'Signature').
newtype PublicKey = PublicKey Text
  deriving stock (Eq, Ord, Show)

parsePublicKey :: Text -> Maybe PublicKey
parsePublicKey text =
  PublicKey text <$ guard (armoredPublicKeyHeader `Text.isPrefixOf` Text.stripStart text)

-- | The first line of the block that @gpg --export --armor@ writes.
armoredPublicKeyHeader :: Text
armoredPublicKeyHeader = "-----BEGIN PGP PUBLIC KEY BLOCK-----"

-- | A signature that was made when its key had already expired, as gpgv
-- reports the two times. A signature made before its key expired stays good
-- after the expiry: expiry stops a key from making new signatures, and a key
-- that is no longer trusted is revoked instead.
data KeyExpiry = KeyExpiry
  { signedAt :: UTCTime
  , keyExpiredAt :: UTCTime
  }
  deriving stock (Eq, Show)

-- | A SHA-256 digest in the OCI spelling: @sha256:@ and 64 lowercase
-- hexadecimal characters, as the registry addresses a blob.
--
-- Uppercase is rejected and not converted to lowercase, because 'Eq' and
-- 'Ord' compare the text. A digest in uppercase would not be equal to the
-- digest that "Dar" computes for the same DAR, so a report with it would not
-- be found.
newtype Sha256 = Sha256 Text
  deriving stock (Eq, Ord, Show)

instance FromJSON Sha256 where
  parseJSON = withText "Sha256" $ \text ->
    maybe (fail ("invalid sha256 digest: " <> Text.unpack text)) pure (parseSha256 text)

parseSha256 :: Text -> Maybe Sha256
parseSha256 text = Sha256 text <$ guard (isSha256 text)

isSha256 :: Text -> Bool
isSha256 text = case Text.stripPrefix "sha256:" text of
  Just hexadecimal ->
    Text.length hexadecimal == 64
      && Text.all (\character -> isDigit character || (isAsciiLower character && character <= 'f')) hexadecimal
  Nothing -> False

newtype DarDigest = DarDigest Sha256
  deriving stock (Eq, Ord, Show)
  deriving newtype (FromJSON)

newtype SourceDigest = SourceDigest Sha256
  deriving stock (Eq, Ord, Show)
  deriving newtype (FromJSON)

-- | A git commit hash, as @git rev-parse@ prints it. Its format is not
-- checked, because the code only shows it.
newtype CommitHash = CommitHash Text
  deriving stock (Eq, Ord, Show)
