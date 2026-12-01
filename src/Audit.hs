-- | Which audit reports of the identity repository apply to a DAR, and the
-- output of the tool.
--
-- An audit report is about the DAR whose digest is its @dar-hash@.
-- 'checkReports' uses only the reports with the digest of the DAR, and not the
-- reports of the DARs of its dependencies.
module Audit
  ( MainPackage (..)
  , Dar (..)
  , ReportStatus (..)
  , CheckedReport (..)
  , AuditResult (..)
  , checkReports
  , auditExitCode
  , renderAuditResult
  ) where

import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as Text
import Data.Time (UTCTime, defaultTimeLocale, formatTime)
import System.Exit (ExitCode (..))
import Types.Audit
import Types.Identity (Fingerprint (..), IdentityKey (..), KeyRevocation (..), RevokedKey (..), renderRevocationReason)
import Types.Shared (CommitHash (..), DarDigest, KeyExpiry (..), PackageName (..), ProviderId (..))

-- | The main package of a DAR, which the output shows. 'checkReports' finds
-- the reports of a DAR by its digest and not by its main package.
data MainPackage = MainPackage
  { qualifiedPackageId :: Text
    -- ^ The file name of the main DALF in the DAR, without @.dalf@.
  , name :: PackageName
  , version :: Text
  }
  deriving stock (Eq, Show)

-- | A DAR: its digest, which is the @dar-hash@ of a report about it, and its
-- main package.
data Dar = Dar
  { digest :: DarDigest
  , mainPackage :: MainPackage
  }
  deriving stock (Eq, Show)

-- | Whether a report applies to the DAR. A report that is valid can still have
-- the decision "failed".
data ReportStatus
  = Valid
  | AuditRevoked Text
    -- ^ The reason, as the output shows it.
  | IdentityRevoked Text
    -- ^ A key of the auditor's identity is revoked. The reason, as the output
    -- shows it.
  | KeyExpired Text
    -- ^ The report was signed after the auditor's key expired. The reason, as
    -- the output shows it.
  deriving stock (Eq, Show)

renderReportStatus :: ReportStatus -> Text
renderReportStatus = \case
  Valid -> "valid"
  AuditRevoked _ -> "revoked"
  IdentityRevoked _ -> "identity revoked"
  KeyExpired _ -> "key expired"

invalidReason :: ReportStatus -> Maybe Text
invalidReason = \case
  Valid -> Nothing
  AuditRevoked reason -> Just reason
  IdentityRevoked reason -> Just reason
  KeyExpired reason -> Just reason

data CheckedReport = CheckedReport
  { status :: ReportStatus
  , auditor :: ProviderId
  , decision :: Decision
  , date :: UTCTime
    -- ^ The date of the decision of the auditor.
  , message :: Text
    -- ^ The auditor's message about the audit.
  , passed :: Bool
    -- ^ Whether the status is 'Valid' and the decision is 'Passed'.
  }
  deriving stock (Eq, Show)

data AuditResult = AuditResult
  { commit :: CommitHash
    -- ^ The commit of the identity repository that was read.
  , uncommittedChanges :: Bool
    -- ^ Whether the files that were read differ from 'commit'.
  , mainPackage :: MainPackage
  , reports :: [CheckedReport]
  }
  deriving stock (Eq, Show)

-- | The reports about a DAR, checked by the rules of their version.
checkReports :: IdentityRepository -> Dar -> [CheckedReport]
checkReports repository dar = map checkReport (Map.findWithDefault [] dar.digest repository.audits)
  where
    checkReport audit = case audit.report.version of
      ReportVersion1 ->
        CheckedReport
          { status = statusVersion1 audit
          , auditor = audit.report.auditor
          , decision = audit.report.assessment.decision
          , date = audit.report.assessment.date
          , message = audit.report.assessment.message
          , passed = audit.passed
          }

    statusVersion1 audit
      | Just revocation <- audit.revocation =
          AuditRevoked ("the auditor revoked the report" <> if Text.null revocation.reason then "" else ": " <> revocation.reason)
      | Just revokedKey <- audit.identityRevocation =
          let Fingerprint fingerprint = revokedKey.revokedKey.fingerprint
           in IdentityRevoked
                ( "the auditor's key "
                    <> fingerprint
                    <> " is revoked as "
                    <> renderRevocationReason revokedKey.revocation.reason
                    <> ", which invalidates every report of the auditor"
                )
      | Just keyExpiry <- audit.keyExpiry =
          KeyExpired
            ( "the report was signed on "
                <> renderDay keyExpiry.signedAt
                <> ", after the auditor's key expired on "
                <> renderDay keyExpiry.keyExpiredAt
            )
      | otherwise = Valid

-- | The exit code of the tool: 0 when the DAR has a valid report that passed
-- and no valid report that failed, 2 when it does not have reports, and 4
-- otherwise. 1 is for a failure of the command.
--
-- One valid report with the decision "failed" is enough for 4, also when a
-- valid report of another auditor passed. A report that is not valid does not
-- count either way.
auditExitCode :: AuditResult -> ExitCode
auditExitCode auditResult
  | any validAndFailed auditResult.reports = ExitFailure 4
  | any (.passed) auditResult.reports = ExitSuccess
  | null auditResult.reports = ExitFailure 2
  | otherwise = ExitFailure 4
  where
    validAndFailed report = report.status == Valid && report.decision == Failed

-- | The output of the tool as text.
--
-- A report that is not valid does not apply to the DAR, so it is not listed
-- with the valid reports. The output gives the number of these reports, and
-- lists them after the valid reports.
renderAuditResult :: AuditResult -> Text
renderAuditResult auditResult =
  Text.unlines $
    [ "identity repository at "
        <> commitText
        <> (if auditResult.uncommittedChanges then ", with uncommitted changes" else "")
    , ""
    ]
      <> renderReports validReports
      <> case otherReports of
        [] -> []
        _ ->
          ["", "!! " <> countOfOthers <> " not valid and " <> were <> " ignored"]
            <> renderReports otherReports
  where
    validReports = filter ((== Valid) . (.status)) auditResult.reports
    otherReports = filter ((/= Valid) . (.status)) auditResult.reports
    (countOfOthers, were) = case length otherReports of
      1 -> ("1 audit is", "was")
      count -> (Text.pack (show count) <> " audits are", "were")
    PackageName packageName = auditResult.mainPackage.name
    CommitHash commitText = auditResult.commit

    renderReports reports =
      [ "  " <> Text.unwords (filter (not . Text.null) [packageName, auditResult.mainPackage.version])
      , "    " <> auditResult.mainPackage.qualifiedPackageId
      ]
        <> case reports of
          -- "no audit" is not correct when there are reports that are not
          -- valid.
          [] -> ["    " <> if null auditResult.reports then "no audit" else "no valid audit"]
          _ ->
            concatMap
              (renderReport (maximum (map (Text.length . leadOf) reports)) (maximum (map (Text.length . auditorName) reports)))
              reports

    renderReport leadWidth auditorWidth report =
      [ "    "
          <> pad leadWidth (leadOf report)
          <> "  "
          <> pad auditorWidth (auditorName report)
          <> "  "
          <> renderDay report.date
      ]
        -- Show the auditor's message for a valid report, and the reason for a
        -- report that is not valid.
        <> map ("      " <>) (wrap 72 (fromMaybe report.message (invalidReason report.status)))

    -- The text at the start of the line of a report: the decision of a valid
    -- report, and the status of a report that is not valid.
    leadOf report = case report.status of
      Valid -> renderDecision report.decision
      status -> renderReportStatus status

    auditorName report = let ProviderId auditor = report.auditor in auditor

    pad width text = text <> Text.replicate (width - Text.length text) " "

renderDay :: UTCTime -> Text
renderDay = Text.pack . formatTime defaultTimeLocale "%Y-%m-%d"

-- | Breaks a text into lines of at most the width, at spaces. A word that is
-- longer than the width gets a line of its own.
wrap :: Int -> Text -> [Text]
wrap width text = case Text.words text of
  [] -> []
  firstWord : otherWords -> reverse (foldl addWord [firstWord] otherWords)
  where
    addWord wrapped word = case wrapped of
      line : earlierLines
        | Text.length line + 1 + Text.length word <= width -> (line <> " " <> word) : earlierLines
      _ -> word : wrapped
