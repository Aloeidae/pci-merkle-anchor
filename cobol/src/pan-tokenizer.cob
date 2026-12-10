       IDENTIFICATION DIVISION.
       PROGRAM-ID. PAN-TOKENIZER.

       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT IN-FILE ASSIGN TO WS-IN-PATH
               ORGANIZATION IS LINE SEQUENTIAL
               FILE STATUS IS WS-IN-STATUS.
           SELECT OUT-FILE ASSIGN TO WS-OUT-PATH
               ORGANIZATION IS LINE SEQUENTIAL
               FILE STATUS IS WS-OUT-STATUS.

       DATA DIVISION.
       FILE SECTION.
       FD  IN-FILE.
       COPY "CLEARING-IN.cpy".

       FD  OUT-FILE.
       COPY "TOKEN-AUDIT.cpy".

       WORKING-STORAGE SECTION.
       01  WS-IN-PATH                  PIC X(256) VALUE "clearing.dat".
       01  WS-OUT-PATH                 PIC X(256) VALUE "audit.dat".
       01  WS-SALT                     PIC X(16) VALUE "PCI-CDE-SALT-01 ".
       01  WS-ENV-SALT                 PIC X(16) VALUE SPACES.
       01  WS-IN-STATUS                PIC XX VALUE "00".
       01  WS-OUT-STATUS               PIC XX VALUE "00".
       01  WS-EOF                      PIC 9(1) VALUE 0.
       01  WS-PAN-LEN                  PIC 9(2) VALUE 0.
       01  WS-IDX                      PIC 9(2) VALUE 0.
       01  WS-CHAR                     PIC X(1).
       01  WS-DIGIT                    PIC 9(2) VALUE 0.
       01  WS-LUHN-SUM                 PIC 9(4) VALUE 0.
       01  WS-DOUBLE                   PIC 9(1) VALUE 0.
       01  WS-LUHN-OK                  PIC 9(1) VALUE 0.
       01  WS-LAST4-POS                PIC 9(2) VALUE 0.
       01  WS-MASKED-WORK              PIC X(19) VALUE SPACES.
       01  WS-HASH-ACC                 PIC 9(16) COMP-3 VALUE 0.
       01  WS-ORD                      PIC 9(3) VALUE 0.
       01  WS-HASH-DISP                PIC 9(16) VALUE 0.
       01  WS-TOTAL-COUNT              PIC 9(9) COMP-3 VALUE 0.
       01  WS-TOTAL-CENTS              PIC 9(15) COMP-3 VALUE 0.

       PROCEDURE DIVISION.
           ACCEPT WS-IN-PATH FROM ARGUMENT-VALUE
           IF WS-IN-PATH = SPACES
               MOVE "clearing.dat" TO WS-IN-PATH
           END-IF
           ACCEPT WS-OUT-PATH FROM ARGUMENT-VALUE
           IF WS-OUT-PATH = SPACES
               MOVE "audit.dat" TO WS-OUT-PATH
           END-IF
           ACCEPT WS-ENV-SALT FROM ENVIRONMENT "PCI_TOKEN_SALT"
           IF WS-ENV-SALT NOT = SPACES
               MOVE WS-ENV-SALT TO WS-SALT
           END-IF

           OPEN INPUT IN-FILE
           IF WS-IN-STATUS NOT = "00"
               DISPLAY "ERR: cannot open clearing file"
               STOP RUN RETURNING 1
           END-IF

           OPEN OUTPUT OUT-FILE
           IF WS-OUT-STATUS NOT = "00"
               DISPLAY "ERR: cannot open audit file"
               CLOSE IN-FILE
               STOP RUN RETURNING 1
           END-IF

           PERFORM UNTIL WS-EOF = 1
               READ IN-FILE
                   AT END
                       MOVE 1 TO WS-EOF
                   NOT AT END
                       PERFORM PROCESS-RECORD
               END-READ
           END-PERFORM

           CLOSE IN-FILE
           CLOSE OUT-FILE
           STOP RUN RETURNING 0.

       PROCESS-RECORD.
           INITIALIZE TOKEN-AUDIT-REC
           MOVE CLR-BATCH-ID     TO AUD-BATCH-ID
           MOVE CLR-SEQ-NO       TO AUD-SEQ-NO
           MOVE CLR-AMOUNT-CENTS TO AUD-AMOUNT-CENTS
           MOVE CLR-CURRENCY     TO AUD-CURRENCY
           MOVE CLR-MERCHANT-ID  TO AUD-MERCHANT-ID
           MOVE CLR-AUTH-CODE    TO AUD-AUTH-CODE
           MOVE CLR-TIMESTAMP    TO AUD-TIMESTAMP

           PERFORM VALIDATE-LUHN
           IF WS-LUHN-OK = 0
               MOVE "TKN-INVALID-PAN     " TO AUD-PAN-TOKEN
               MOVE "INVALID-PAN" TO AUD-MASKED-PAN
               MOVE "REJ " TO AUD-STATUS
               WRITE TOKEN-AUDIT-REC
               EXIT PARAGRAPH
           END-IF

           PERFORM BUILD-MASK
           PERFORM BUILD-SURROGATE-TOKEN
           MOVE WS-MASKED-WORK TO AUD-MASKED-PAN
           MOVE "OK  " TO AUD-STATUS
           ADD 1 TO WS-TOTAL-COUNT
           ADD CLR-AMOUNT-CENTS TO WS-TOTAL-CENTS
           WRITE TOKEN-AUDIT-REC.

       VALIDATE-LUHN.
           MOVE 0 TO WS-LUHN-OK
           MOVE 0 TO WS-PAN-LEN
           MOVE 0 TO WS-LUHN-SUM
           MOVE 0 TO WS-DOUBLE

           PERFORM VARYING WS-IDX FROM 1 BY 1
               UNTIL WS-IDX > 19
               MOVE CLR-PAN(WS-IDX:1) TO WS-CHAR
               IF WS-CHAR = SPACE
                   EXIT PERFORM
               END-IF
               IF WS-CHAR < "0" OR WS-CHAR > "9"
                   EXIT PARAGRAPH
               END-IF
               ADD 1 TO WS-PAN-LEN
           END-PERFORM

           IF WS-PAN-LEN < 13 OR WS-PAN-LEN > 19
               EXIT PARAGRAPH
           END-IF

           PERFORM VARYING WS-IDX FROM WS-PAN-LEN BY -1
               UNTIL WS-IDX < 1
               COMPUTE WS-DIGIT =
                   FUNCTION NUMVAL(CLR-PAN(WS-IDX:1))
               IF WS-DOUBLE = 1
                   MULTIPLY WS-DIGIT BY 2 GIVING WS-DIGIT
                   IF WS-DIGIT > 9
                       SUBTRACT 9 FROM WS-DIGIT
                   END-IF
                   MOVE 0 TO WS-DOUBLE
               ELSE
                   MOVE 1 TO WS-DOUBLE
               END-IF
               ADD WS-DIGIT TO WS-LUHN-SUM
           END-PERFORM

           IF FUNCTION MOD(WS-LUHN-SUM, 10) = 0
               MOVE 1 TO WS-LUHN-OK
           END-IF.

       BUILD-MASK.
           MOVE SPACES TO WS-MASKED-WORK
           MOVE CLR-PAN(1:6) TO WS-MASKED-WORK(1:6)
           COMPUTE WS-LAST4-POS = WS-PAN-LEN - 3
           PERFORM VARYING WS-IDX FROM 7 BY 1
               UNTIL WS-IDX >= WS-LAST4-POS
               MOVE "*" TO WS-MASKED-WORK(WS-IDX:1)
           END-PERFORM
           MOVE CLR-PAN(WS-LAST4-POS:4)
               TO WS-MASKED-WORK(WS-LAST4-POS:4).

      *    Deterministic surrogate token; raw PAN never leaves CDE.
       BUILD-SURROGATE-TOKEN.
           MOVE 5381 TO WS-HASH-ACC
           PERFORM VARYING WS-IDX FROM 1 BY 1
               UNTIL WS-IDX > WS-PAN-LEN
               COMPUTE WS-ORD = FUNCTION ORD(CLR-PAN(WS-IDX:1))
               COMPUTE WS-HASH-ACC = FUNCTION MOD(
                   (WS-HASH-ACC * 33) + WS-ORD,
                   10000000000000000)
           END-PERFORM
           PERFORM VARYING WS-IDX FROM 1 BY 1
               UNTIL WS-IDX > 16
               COMPUTE WS-ORD = FUNCTION ORD(WS-SALT(WS-IDX:1))
               COMPUTE WS-HASH-ACC = FUNCTION MOD(
                   (WS-HASH-ACC * 33) + WS-ORD,
                   10000000000000000)
           END-PERFORM
           MOVE WS-HASH-ACC TO WS-HASH-DISP
           STRING "TKN-" DELIMITED BY SIZE
                  WS-HASH-DISP DELIMITED BY SIZE
                  INTO AUD-PAN-TOKEN
           END-STRING.
