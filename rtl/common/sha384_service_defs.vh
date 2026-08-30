`ifndef SHA384_SERVICE_DEFS_VH
`define SHA384_SERVICE_DEFS_VH

// Generic service response status values.
`define SHA384_STATUS_OK               8'h00
`define SHA384_ERR_MALFORMED_HEADER    8'h01
`define SHA384_ERR_INCOMPLETE_HEADER   8'h02
`define SHA384_ERR_WRONG_LENGTH        8'h03
`define SHA384_ERR_UNSUPPORTED_OP      8'h04
`define SHA384_ERR_CAPABILITY          8'h05
`define SHA384_ERR_PROTOCOL            8'h06
`define SHA384_ERR_INVALID_CONTEXT     8'h07
`define SHA384_ERR_STALE_STATE         8'h08
`define SHA384_ERR_ABORTED             8'h09

// Streaming SHA core status values.
`define SHA384_STS_OK                  32'h00000000
`define SHA384_STS_ERR_UNSUPPORTED_JOB 32'h00000001
`define SHA384_STS_ERR_STREAM_KEEP     32'h00000002
`define SHA384_STS_ERR_STREAM_LAST     32'h00000003
`define SHA384_STS_ERR_CORE            32'h00000004
`define SHA384_STS_ERR_PROTOCOL        32'h00000005

// Generic combined-service command encoding.
`define SHA384_CLASS_CONTEXT           2'b00
`define SHA384_CLASS_CRYPTO            2'b01
`define SHA384_OP_CONTEXT_LOAD         6'h01
`define SHA384_OP_CONTEXT_CLEAR        6'h02
`define SHA384_OP_HASH                 6'h01
`define SHA384_OP_HMAC                 6'h02
`define SHA384_OP_HKDF_EXTRACT         6'h03
`define SHA384_OP_HKDF_EXPAND_BLOCK    6'h04

`endif
