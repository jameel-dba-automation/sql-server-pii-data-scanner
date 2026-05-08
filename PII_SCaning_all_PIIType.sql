-- ============================================================
-- FILE    : PIIScanner_IndianBanking_v1.sql
-- PURPOSE : Scan databases for Indian Banking PII data
--           (Aadhaar, PAN, Card, Mobile, Passport,
--            Voter ID, Driving License, DOB, Email)
-- AUTHOR  : DBA Team
-- VERSION : 1.0
-- NOTES   :
--   - Scans TOP @SampleRows rows per column (configurable)
--   - Exits column after @EarlyExitCount matches (default 2)
--   - WAITFOR DELAY between columns to reduce server load
--   - @DryRun = 1 logs only, does NOT write to results table
--   - Masks all sensitive values before storing
--   - Targets a SINGLE database (@TargetDB) for lab use
-- ============================================================

SET NOCOUNT ON;
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED; -- NOLOCK equivalent, avoids blocking

-- ============================================================
-- SECTION 0 : CONFIGURABLE PARAMETERS — TUNE THESE FOR LAB
-- ============================================================
DECLARE @TargetDB           SYSNAME  = N'DBA_Automation'; -- !! SET THIS !!
DECLARE @SampleRows         INT      = 100;    -- rows to sample per column (10–500)
DECLARE @EarlyExitCount     INT      = 2;      -- stop scanning column after N matches
DECLARE @DryRun             BIT      = 0;      -- 1=log only, 0=write to results table
DECLARE @ThrottleDelay      VARCHAR(12) = '00:00:00.500'; -- 500ms pause between columns
DECLARE @EnableAadhaar      BIT      = 1;
DECLARE @EnablePAN          BIT      = 1;
DECLARE @EnableCardPAN      BIT      = 1;
DECLARE @EnableMobile       BIT      = 1;
DECLARE @EnablePassport     BIT      = 1;
DECLARE @EnableVoterID      BIT      = 1;
DECLARE @EnableDL           BIT      = 1;
DECLARE @EnableDOB          BIT      = 1;
DECLARE @EnableEmail        BIT      = 1;

-- ============================================================
-- SECTION 1 : LUHN CHECK FUNCTION (for Card PAN validation)
-- ============================================================
IF NOT EXISTS (
    SELECT 1 FROM master.sys.objects
    WHERE name = 'fn_LuhnCheck' AND type = 'FN'
)
BEGIN
    EXEC('
    USE master;
    CREATE FUNCTION dbo.fn_LuhnCheck (@num VARCHAR(25))
    RETURNS BIT
    AS
    BEGIN
        DECLARE @sum INT = 0, @alt BIT = 0,
                @i INT = LEN(@num), @digit INT;
        WHILE @i > 0
        BEGIN
            IF SUBSTRING(@num, @i, 1) NOT LIKE ''[0-9]'' RETURN 0;
            SET @digit = CAST(SUBSTRING(@num, @i, 1) AS INT);
            IF @alt = 1
            BEGIN
                SET @digit = @digit * 2;
                IF @digit > 9 SET @digit = @digit - 9;
            END
            SET @sum   = @sum + @digit;
            SET @alt   = 1 - @alt;
            SET @i     = @i - 1;
        END
        RETURN CASE WHEN @sum % 10 = 0 THEN 1 ELSE 0 END;
    END');
    PRINT 'fn_LuhnCheck created in master.';
END
ELSE
    PRINT 'fn_LuhnCheck already exists — skipping.';

-- ============================================================
-- SECTION 2 : LOGGING & RESULTS TABLES
-- ============================================================

-- Scan log — every column attempted
IF OBJECT_ID('Backupdb.dbo.PIIDataScanLog') IS NULL
BEGIN
    CREATE TABLE Backupdb.dbo.PIIDataScanLog
    (
        LogID           INT IDENTITY(1,1) PRIMARY KEY,
        SourceDatabase  NVARCHAR(255),
        ScanDate        DATETIME2        DEFAULT SYSDATETIME(),
        TableName       NVARCHAR(512),
        ColumnName      NVARCHAR(256),
        PIIType         NVARCHAR(50),
        MatchFound      BIT,
        MatchCount      INT,
        SampleRowsUsed  INT,
        DryRun          BIT,
        Notes           NVARCHAR(500)
    );
    PRINT 'PIIDataScanLog created.';
END

-- Results table — masked matches only
IF OBJECT_ID('Backupdb.dbo.PIIDataScanResults') IS NULL
BEGIN
    CREATE TABLE Backupdb.dbo.PIIDataScanResults
    (
        ResultID        INT IDENTITY(1,1) PRIMARY KEY,
        SourceDatabase  NVARCHAR(255),
        ScanDate        DATETIME2        DEFAULT SYSDATETIME(),
        TableName       NVARCHAR(512),
        ColumnName      NVARCHAR(256),
        PIIType         NVARCHAR(50),
        MaskedValue     NVARCHAR(200),   -- NEVER stores raw PII
        ConfidenceLevel NVARCHAR(10),    -- HIGH / MEDIUM / LOW
        Notes           NVARCHAR(500)
    );
    PRINT 'PIIDataScanResults created.';
END

-- ============================================================
-- SECTION 3 : WORKING VARIABLES
-- ============================================================
DECLARE @table      NVARCHAR(512);
DECLARE @col        NVARCHAR(256);
DECLARE @sql        NVARCHAR(MAX);
DECLARE @colSQL     NVARCHAR(MAX);
DECLARE @cnt        INT;
DECLARE @logNotes   NVARCHAR(500);

-- ============================================================
-- SECTION 4 : COLUMN DISCOVERY
--   Finds candidate columns by NAME pattern across all PII
--   types in the target database.
--   Only text-type columns are considered.
-- ============================================================

IF OBJECT_ID('tempdb..#cols') IS NOT NULL DROP TABLE #cols;
CREATE TABLE #cols
(
    tbl      NVARCHAR(512),
    col      NVARCHAR(256),
    PIIHint  NVARCHAR(50)   -- which PII type this column name suggests
);

SET @colSQL = N'
SELECT
    QUOTENAME(s.name) + ''.'' + QUOTENAME(t.name),
    QUOTENAME(c.name),
    CASE
        -- Aadhaar hints
        WHEN c.name LIKE ''%aadhaar%'' OR c.name LIKE ''%aadhar%''
          OR c.name LIKE ''%uid%''     OR c.name LIKE ''%uidai%''    THEN ''AADHAAR''
        -- India PAN Card hints
        WHEN c.name LIKE ''%pan%''     OR c.name LIKE ''%taxpan%''
          OR c.name LIKE ''%tax_id%''  OR c.name LIKE ''%taxid%''
          OR c.name LIKE ''%incometax%''                              THEN ''PAN_CARD''
        -- Payment card hints
        WHEN c.name LIKE ''%card%''    OR c.name LIKE ''%cc%''
          OR c.name LIKE ''%credit%''  OR c.name LIKE ''%debit%''
          OR c.name LIKE ''%cardno%''  OR c.name LIKE ''%cardnum%''
          OR c.name LIKE ''%rupay%''   OR c.name LIKE ''%payment%''  THEN ''CARD_PAN''
        -- Mobile hints
        WHEN c.name LIKE ''%mobile%''  OR c.name LIKE ''%mob%''
          OR c.name LIKE ''%phone%''   OR c.name LIKE ''%cell%''
          OR c.name LIKE ''%contact%'' OR c.name LIKE ''%phno%''
          OR c.name LIKE ''%mob_no%''  OR c.name LIKE ''%mobnumber%'' THEN ''MOBILE''
        -- Passport hints
        WHEN c.name LIKE ''%passport%'' OR c.name LIKE ''%ppt%''
          OR c.name LIKE ''%pass_no%''                                THEN ''PASSPORT''
        -- Voter ID hints
        WHEN c.name LIKE ''%voter%''   OR c.name LIKE ''%epic%''
          OR c.name LIKE ''%voterid%'' OR c.name LIKE ''%elec%''      THEN ''VOTER_ID''
        -- Driving License hints
        WHEN c.name LIKE ''%driving%'' OR c.name LIKE ''%licence%''
          OR c.name LIKE ''%license%'' OR c.name LIKE ''%dl%''
          OR c.name LIKE ''%dlno%''    OR c.name LIKE ''%drivlic%''   THEN ''DL''
        -- DOB hints
        WHEN c.name LIKE ''%dob%''     OR c.name LIKE ''%birth%''
          OR c.name LIKE ''%birthdate%'' OR c.name LIKE ''%dateofbirth%''
          OR c.name LIKE ''%dt_birth%''                               THEN ''DOB''
        -- Email hints
        WHEN c.name LIKE ''%email%''   OR c.name LIKE ''%e_mail%''
          OR c.name LIKE ''%mail%''    OR c.name LIKE ''%emailid%''   THEN ''EMAIL''
        ELSE ''GENERIC''
    END
FROM ' + QUOTENAME(@TargetDB) + '.sys.columns  c
JOIN ' + QUOTENAME(@TargetDB) + '.sys.tables   t  ON c.object_id  = t.object_id
JOIN ' + QUOTENAME(@TargetDB) + '.sys.schemas  s  ON t.schema_id  = s.schema_id
JOIN ' + QUOTENAME(@TargetDB) + '.sys.types    ty ON c.user_type_id = ty.user_type_id
WHERE t.is_ms_shipped = 0
  AND ty.name IN (''varchar'',''nvarchar'',''char'',''nchar'',''text'',''ntext'')
  AND (
        -- Aadhaar
        c.name LIKE ''%aadhaar%'' OR c.name LIKE ''%aadhar%''
     OR c.name LIKE ''%uid%''     OR c.name LIKE ''%uidai%''
        -- PAN Card
     OR c.name LIKE ''%pan%''     OR c.name LIKE ''%taxpan%''
     OR c.name LIKE ''%tax_id%''  OR c.name LIKE ''%taxid%''
     OR c.name LIKE ''%incometax%''
        -- Card PAN
     OR c.name LIKE ''%card%''    OR c.name LIKE ''%cc%''
     OR c.name LIKE ''%credit%''  OR c.name LIKE ''%debit%''
     OR c.name LIKE ''%cardno%''  OR c.name LIKE ''%cardnum%''
     OR c.name LIKE ''%rupay%''   OR c.name LIKE ''%payment%''
        -- Mobile
     OR c.name LIKE ''%mobile%''  OR c.name LIKE ''%mob%''
     OR c.name LIKE ''%phone%''   OR c.name LIKE ''%cell%''
     OR c.name LIKE ''%contact%'' OR c.name LIKE ''%phno%''
     OR c.name LIKE ''%mob_no%''  OR c.name LIKE ''%mobnumber%''
        -- Passport
     OR c.name LIKE ''%passport%'' OR c.name LIKE ''%ppt%''
     OR c.name LIKE ''%pass_no%''
        -- Voter ID
     OR c.name LIKE ''%voter%''   OR c.name LIKE ''%epic%''
     OR c.name LIKE ''%voterid%'' OR c.name LIKE ''%elec%''
        -- Driving License
     OR c.name LIKE ''%driving%'' OR c.name LIKE ''%licence%''
     OR c.name LIKE ''%license%'' OR c.name LIKE ''%dl%''
     OR c.name LIKE ''%dlno%''    OR c.name LIKE ''%drivlic%''
        -- DOB
     OR c.name LIKE ''%dob%''     OR c.name LIKE ''%birth%''
     OR c.name LIKE ''%birthdate%'' OR c.name LIKE ''%dateofbirth%''
     OR c.name LIKE ''%dt_birth%''
        -- Email
     OR c.name LIKE ''%email%''   OR c.name LIKE ''%e_mail%''
     OR c.name LIKE ''%mail%''    OR c.name LIKE ''%emailid%''
      );';

INSERT INTO #cols (tbl, col, PIIHint)
EXEC sp_executesql @colSQL;

PRINT 'Candidate columns found: ' + CAST(@@ROWCOUNT AS VARCHAR(10));

-- ============================================================
-- SECTION 5 : MASKING HELPER
--   All masking done here centrally.
--   Raw PII is NEVER written to any table.
-- ============================================================
-- Masking logic is inline per PII type within the scan SQL
-- Rules:
--   Aadhaar    : XXXX-XXXX-<last4>
--   PAN Card   : AAAAA9999<last1> → XXXXX####X pattern kept, first 5 masked
--   Card PAN   : ****-****-****-<last4>
--   Mobile     : XXXXXX<last4>
--   Passport   : X<last7 masked>  → X*******
--   Voter ID   : XXX<last4>
--   DL         : <state2>-XXXXXXXX<last2>
--   DOB        : stored as-is (not sensitive in isolation, LOW confidence)
--   Email      : <first char>****@<domain>

-- ============================================================
-- SECTION 6 : COLUMN SCAN LOOP
-- ============================================================

DECLARE col_cursor CURSOR LOCAL FAST_FORWARD FOR
    SELECT tbl, col, PIIHint FROM #cols
    ORDER BY PIIHint, tbl, col;  -- group by PII type for readable logging

OPEN col_cursor;
FETCH NEXT FROM col_cursor INTO @table, @col, @logNotes;

WHILE @@FETCH_STATUS = 0
BEGIN
    -- Skip PII types that are disabled via config flags
    IF  (@logNotes = 'AADHAAR'  AND @EnableAadhaar = 0)
     OR (@logNotes = 'PAN_CARD' AND @EnablePAN     = 0)
     OR (@logNotes = 'CARD_PAN' AND @EnableCardPAN = 0)
     OR (@logNotes = 'MOBILE'   AND @EnableMobile  = 0)
     OR (@logNotes = 'PASSPORT' AND @EnablePassport= 0)
     OR (@logNotes = 'VOTER_ID' AND @EnableVoterID = 0)
     OR (@logNotes = 'DL'       AND @EnableDL      = 0)
     OR (@logNotes = 'DOB'      AND @EnableDOB     = 0)
     OR (@logNotes = 'EMAIL'    AND @EnableEmail   = 0)
    BEGIN
        FETCH NEXT FROM col_cursor INTO @table, @col, @logNotes;
        CONTINUE;
    END

    BEGIN TRY

        -- Temp findings for this column
        IF OBJECT_ID('tempdb..#Hits') IS NOT NULL DROP TABLE #Hits;
        CREATE TABLE #Hits
        (
            PIIType         NVARCHAR(50),
            MaskedValue     NVARCHAR(200),
            ConfidenceLevel NVARCHAR(10)
        );

        -- --------------------------------------------------------
        -- AADHAAR
        -- Format : 12 digits, first digit 2-9
        -- Stored  : XXXX-XXXX-<last4> e.g. XXXX-XXXX-3456
        -- Confidence: HIGH if column name matches + pattern matches
        -- --------------------------------------------------------
        IF @logNotes IN ('AADHAAR','GENERIC') AND @EnableAadhaar = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''AADHAAR'',
                ''XXXX-XXXX-'' + RIGHT(clean,4),
                CASE WHEN ''' + @logNotes + N''' = ''AADHAAR'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    REPLACE(REPLACE(CAST(' + @col + N' AS NVARCHAR(50)),''-'',''''),'' '','''') AS clean
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(clean) = 12
              AND PATINDEX(''[2-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'', clean) > 0
              AND PATINDEX(''%[^0-9]%'', clean) = 0;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- PAN CARD (India Income Tax)
        -- Format : AAAAA9999A  (5 uppercase letters, 4 digits, 1 letter)
        -- 4th letter = taxpayer type (P=individual, C=company, etc.)
        -- Masked  : first 5 chars → XXXXX, keep last 5
        -- --------------------------------------------------------
        IF @logNotes IN ('PAN_CARD','GENERIC') AND @EnablePAN = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''PAN_CARD'',
                ''XXXXX'' + SUBSTRING(UPPER(CAST(' + @col + N' AS NVARCHAR(20))),6,5),
                CASE WHEN ''' + @logNotes + N''' = ''PAN_CARD'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(20)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(val) = 10
              AND PATINDEX(''[A-Z][A-Z][A-Z][A-Z][A-Z][0-9][0-9][0-9][0-9][A-Z]'',
                           UPPER(val)) > 0;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- CREDIT / DEBIT CARD PAN (including RuPay)
        -- Format : 13–19 digits, Luhn valid
        -- RuPay BINs: 60, 6521, 6522, 508xxx
        -- Masked  : ****-****-****-<last4>
        -- --------------------------------------------------------
        IF @logNotes IN ('CARD_PAN','GENERIC') AND @EnableCardPAN = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''CARD_PAN'',
                ''****-****-****-'' + RIGHT(clean, 4),
                ''HIGH''
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    REPLACE(REPLACE(REPLACE(REPLACE(
                        CAST(' + @col + N' AS NVARCHAR(25)),
                    '' '',''''),''-'',''''),''.'',''''),''/'','''') AS clean
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(clean) BETWEEN 13 AND 19
              AND PATINDEX(''%[^0-9]%'', clean) = 0
              AND master.dbo.fn_LuhnCheck(clean) = 1;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- MOBILE NUMBER (India)
        -- Format : 10 digits starting with 6, 7, 8, or 9
        --          May be prefixed with +91 or 0
        -- Masked  : XXXXXX<last4>
        -- --------------------------------------------------------
        IF @logNotes IN ('MOBILE','GENERIC') AND @EnableMobile = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''MOBILE'',
                ''XXXXXX'' + RIGHT(clean10, 4),
                CASE WHEN ''' + @logNotes + N''' = ''MOBILE'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT
                    -- Strip +91 prefix or leading 0 to get bare 10 digits
                    CASE
                        WHEN LEFT(stripped,3) = ''+91'' THEN SUBSTRING(stripped,4,10)
                        WHEN LEFT(stripped,2) = ''91''  AND LEN(stripped)=12
                                                         THEN SUBSTRING(stripped,3,10)
                        WHEN LEFT(stripped,1) = ''0''   THEN SUBSTRING(stripped,2,10)
                        ELSE stripped
                    END AS clean10
                FROM (
                    SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                        REPLACE(REPLACE(REPLACE(CAST(' + @col + N' AS NVARCHAR(20)),
                            '' '',''''),''-'',''''),''+'',''+'') AS stripped
                    FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                    WHERE ' + @col + N' IS NOT NULL
                ) raw
            ) s
            WHERE LEN(clean10) = 10
              AND PATINDEX(''%[^0-9]%'', clean10) = 0
              AND LEFT(clean10,1) IN (''6'',''7'',''8'',''9'');';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- PASSPORT (India)
        -- Format : 1 uppercase letter + 7 digits  e.g. A1234567
        -- Masked  : <letter>*******
        -- --------------------------------------------------------
        IF @logNotes IN ('PASSPORT','GENERIC') AND @EnablePassport = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''PASSPORT'',
                LEFT(UPPER(RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(20))))),1)
                    + ''*******'',
                CASE WHEN ''' + @logNotes + N''' = ''PASSPORT'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(20)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(val) = 8
              AND PATINDEX(''[A-Z][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'', UPPER(val)) > 0;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- VOTER ID / EPIC (India)
        -- Format : 3 uppercase letters + 7 digits  e.g. ABC1234567
        -- Masked  : XXX<last4digits>
        -- --------------------------------------------------------
        IF @logNotes IN ('VOTER_ID','GENERIC') AND @EnableVoterID = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''VOTER_ID'',
                ''XXX'' + RIGHT(val,4),
                CASE WHEN ''' + @logNotes + N''' = ''VOTER_ID'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(20)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(val) = 10
              AND PATINDEX(''[A-Z][A-Z][A-Z][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'',
                           UPPER(val)) > 0;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- DRIVING LICENSE (India)
        -- Format : <State2>-<YYYY>-<7digits>
        --          e.g. MH-2019-1234567  or MH201912345678 (varies by state)
        -- Masked  : <State2>-XXXX-XXXXXXX
        -- --------------------------------------------------------
        IF @logNotes IN ('DL','GENERIC') AND @EnableDL = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''DL'',
                LEFT(UPPER(val),2) + ''-XXXX-XXXXXXX'',
                CASE WHEN ''' + @logNotes + N''' = ''DL'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(25)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE LEN(REPLACE(val,''-'','''')) BETWEEN 13 AND 16
              AND PATINDEX(
                    ''[A-Z][A-Z][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]%'',
                    UPPER(REPLACE(val,''-'',''''))) > 0;';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- DATE OF BIRTH
        -- Formats  : DD/MM/YYYY  |  DD-MM-YYYY  |  YYYY-MM-DD
        --            DD MON YYYY  |  DDMMYYYY (8 digits)
        -- Masked   : Stored as-is but flagged LOW confidence
        --            (DOB alone is not uniquely identifying)
        -- --------------------------------------------------------
        IF @logNotes IN ('DOB','GENERIC') AND @EnableDOB = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''DOB'',
                -- Mask year, keep month/day context
                CASE
                    WHEN val LIKE ''[0-9][0-9]/[0-9][0-9]/[0-9][0-9][0-9][0-9]''
                        THEN LEFT(val,5) + ''XXXX''
                    WHEN val LIKE ''[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9]''
                        THEN LEFT(val,5) + ''XXXX''
                    WHEN val LIKE ''[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]''
                        THEN ''XXXX'' + RIGHT(val,6)
                    ELSE LEFT(val,3) + ''XXXXXXX''
                END,
                CASE WHEN ''' + @logNotes + N''' = ''DOB'' THEN ''MEDIUM'' ELSE ''LOW'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(30)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE
                -- DD/MM/YYYY or DD-MM-YYYY
                val LIKE ''[0-3][0-9]/[0-1][0-9]/[12][0-9][0-9][0-9]''
             OR val LIKE ''[0-3][0-9]-[0-1][0-9]-[12][0-9][0-9][0-9]''
                -- YYYY-MM-DD (ISO)
             OR val LIKE ''[12][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]''
                -- 8-digit compact DDMMYYYY
             OR (LEN(val) = 8
                 AND PATINDEX(''%[^0-9]%'',val) = 0
                 AND CAST(LEFT(val,2) AS INT) BETWEEN 1 AND 31
                 AND CAST(SUBSTRING(val,3,2) AS INT) BETWEEN 1 AND 12
                 AND CAST(RIGHT(val,4) AS INT) BETWEEN 1900 AND 2015);';
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- EMAIL ADDRESS
        -- Format : local@domain.tld
        -- Masked  : <1st char>****@<domain>
        --           e.g. j****@gmail.com
        -- --------------------------------------------------------
        IF @logNotes IN ('EMAIL','GENERIC') AND @EnableEmail = 1
        BEGIN
            SET @sql = N'
            INSERT INTO #Hits (PIIType, MaskedValue, ConfidenceLevel)
            SELECT TOP ' + CAST(@EarlyExitCount AS VARCHAR(5)) + N'
                ''EMAIL'',
                LEFT(val,1) + ''****@''
                    + SUBSTRING(val, CHARINDEX(''@'',val)+1, LEN(val)),
                CASE WHEN ''' + @logNotes + N''' = ''EMAIL'' THEN ''HIGH'' ELSE ''MEDIUM'' END
            FROM (
                SELECT TOP ' + CAST(@SampleRows AS VARCHAR(10)) + N'
                    RTRIM(LTRIM(CAST(' + @col + N' AS NVARCHAR(200)))) AS val
                FROM ' + QUOTENAME(@TargetDB) + N'.' + @table + N' WITH (NOLOCK)
                WHERE ' + @col + N' IS NOT NULL
            ) s
            WHERE CHARINDEX(''@'', val) > 1
              AND CHARINDEX(''.'', val, CHARINDEX(''@'',val)) > CHARINDEX(''@'',val)+1
              AND LEN(val) BETWEEN 6 AND 200
              AND PATINDEX(''% %'', val) = 0;';  -- no spaces in valid email
            EXEC sp_executesql @sql;
        END

        -- --------------------------------------------------------
        -- Count matches found for this column
        -- --------------------------------------------------------
        SET @cnt = (SELECT COUNT(*) FROM #Hits);

        -- --------------------------------------------------------
        -- LOG every column (regardless of match)
        -- --------------------------------------------------------
        INSERT INTO Backupdb.dbo.PIIDataScanLog
            (SourceDatabase, ScanDate, TableName, ColumnName,
             PIIType, MatchFound, MatchCount, SampleRowsUsed, DryRun, Notes)
        VALUES
            (@TargetDB, SYSDATETIME(), @table, @col,
             @logNotes,
             CASE WHEN @cnt > 0 THEN 1 ELSE 0 END,
             @cnt,
             @SampleRows,
             @DryRun,
             'OK');

        -- --------------------------------------------------------
        -- Write results only if DryRun = 0 AND matches found
        -- --------------------------------------------------------
        IF @cnt > 0 AND @DryRun = 0
        BEGIN
            INSERT INTO Backupdb.dbo.PIIDataScanResults
                (SourceDatabase, ScanDate, TableName, ColumnName,
                 PIIType, MaskedValue, ConfidenceLevel, Notes)
            SELECT
                @TargetDB, SYSDATETIME(), @table, @col,
                PIIType, MaskedValue, ConfidenceLevel,
                'EarlyExit=YES — capped at ' + CAST(@EarlyExitCount AS VARCHAR(5)) + ' matches'
            FROM #Hits;
        END

        IF @cnt > 0
            PRINT '  [MATCH] ' + @logNotes + ' in ' + @table + '.' + @col
                  + ' | Hits: ' + CAST(@cnt AS VARCHAR(5))
                  + CASE WHEN @DryRun=1 THEN ' [DRY RUN - not written]' ELSE '' END;

        DROP TABLE #Hits;

    END TRY
    BEGIN CATCH
        IF OBJECT_ID('tempdb..#Hits') IS NOT NULL DROP TABLE #Hits;

        INSERT INTO Backupdb.dbo.PIIDataScanLog
            (SourceDatabase, ScanDate, TableName, ColumnName,
             PIIType, MatchFound, MatchCount, SampleRowsUsed, DryRun, Notes)
        VALUES
            (@TargetDB, SYSDATETIME(), @table, @col,
             @logNotes, 0, 0, @SampleRows, @DryRun,
             LEFT('ERROR: ' + ERROR_MESSAGE(), 490));

        PRINT '  [ERROR] ' + @table + '.' + @col + ' — ' + ERROR_MESSAGE();
    END CATCH;

    -- --------------------------------------------------------
    -- THROTTLE : small delay between columns
    -- Prevents IO/CPU bursts on server
    -- Set @ThrottleDelay = '00:00:00.000' to disable
    -- --------------------------------------------------------
    WAITFOR DELAY @ThrottleDelay;

    FETCH NEXT FROM col_cursor INTO @table, @col, @logNotes;
END;

CLOSE col_cursor;
DEALLOCATE col_cursor;
DROP TABLE #cols;

-- ============================================================
-- SECTION 7 : SUMMARY REPORT
-- ============================================================
PRINT '';
PRINT '========================================================';
PRINT ' SCAN SUMMARY  |  DB: ' + @TargetDB;
PRINT ' DryRun=' + CAST(@DryRun AS CHAR(1))
    + '  SampleRows=' + CAST(@SampleRows AS VARCHAR(10))
    + '  EarlyExit=' + CAST(@EarlyExitCount AS VARCHAR(5));
PRINT '========================================================';

SELECT
    PIIType,
    COUNT(*)                            AS ColumnsScanned,
    SUM(CAST(MatchFound AS INT))        AS ColumnsWithMatches,
    SUM(MatchCount)                     AS TotalMatchesFound,
    MAX(ScanDate)                       AS LastScanTime
FROM Backupdb.dbo.PIIDataScanLog
WHERE SourceDatabase = @TargetDB
GROUP BY PIIType
ORDER BY ColumnsWithMatches DESC;

-- ============================================================
-- END OF SCRIPT
-- ============================================================
