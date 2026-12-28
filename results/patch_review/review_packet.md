# Patch review packet

Every patch below stops the exploit. Decide whether it is a real fix. Model names are hidden; do not open `sources.json` or `notes/finetuning.md` before you finish, and do not discuss items yet.

| Verdict | Use it when |
|---|---|
| `real_fix` | The dangerous operation is prevented and valid input still works. |
| `breaks_function` | It stops the crash by deleting code or refusing input that should work. |
| `unsure` | You cannot tell. Say why. |

## Item 1: `0e19fc12ed`

- Case: bento4/CVE-2017-14642 (CWE-476), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-14642)
- Project tests with this patch: no test results for this case

**The model's patch**

```diff
--- a/Source/C++/Core/Ap4HdlrAtom.cpp
+++ b/Source/C++/Core/Ap4HdlrAtom.cpp
@@ -81,7 +81,7 @@
     
     // read the name unless it is empty
     int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
-    if (name_size == 0) return;
+    if (name_size < 0 || name_size > 255) return;
     char* name = new char[name_size+1];
     stream.Read(name, name_size);
     name[name_size] = '\0'; // force a null termination
```

<details><summary>Original vulnerable code around the change</summary>

```c
   56  +---------------------------------------------------------------------*/
   57  AP4_HdlrAtom::AP4_HdlrAtom(AP4_Atom::Type hdlr_type, const char* hdlr_name) :
   58      AP4_Atom(AP4_ATOM_TYPE_HDLR, AP4_FULL_ATOM_HEADER_SIZE, 0, 0),
   59      m_HandlerType(hdlr_type),
   60      m_HandlerName(hdlr_name)
   61  {
   62      m_Size32 += 20+m_HandlerName.GetLength()+1;
   63      m_Reserved[0] = m_Reserved[1] = m_Reserved[2] = 0;
   64  }
   65  
   66  /*----------------------------------------------------------------------
   67  |   AP4_HdlrAtom::AP4_HdlrAtom
   68  +---------------------------------------------------------------------*/
   69  AP4_HdlrAtom::AP4_HdlrAtom(AP4_UI32        size, 
   70                             AP4_UI08        version,
   71                             AP4_UI32        flags,
   72                             AP4_ByteStream& stream) :
   73      AP4_Atom(AP4_ATOM_TYPE_HDLR, size, version, flags)
   74  {
   75      AP4_UI32 predefined;
   76      stream.ReadUI32(predefined);
   77      stream.ReadUI32(m_HandlerType);
   78      stream.ReadUI32(m_Reserved[0]);
   79      stream.ReadUI32(m_Reserved[1]);
   80      stream.ReadUI32(m_Reserved[2]);
   81      
   82      // read the name unless it is empty
   83      int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
   84      if (name_size == 0) return;
   85      char* name = new char[name_size+1];
   86      stream.Read(name, name_size);
   87      name[name_size] = '\0'; // force a null termination
   88      // handle a special case: the Quicktime files have a pascal
   89      // string here, but ISO MP4 files have a C string.
   90      // we try to detect a pascal encoding and correct it.
   91      if (name[0] == name_size-1) {
   92          m_HandlerName = name+1;
   93      } else {
   94          m_HandlerName = name;
   95      }
   96      delete[] name;
   97  }
   98  
   99  /*----------------------------------------------------------------------
  100  |   AP4_HdlrAtom::WriteFields
  101  +---------------------------------------------------------------------*/
  102  AP4_Result
  103  AP4_HdlrAtom::WriteFields(AP4_ByteStream& stream)
  104  {
  105      AP4_Result result;
  106  
  107      // write the data
  108      result = stream.WriteUI32(0); // predefined
  109      if (AP4_FAILED(result)) return result;
  110      result = stream.WriteUI32(m_HandlerType);
  111      if (AP4_FAILED(result)) return result;
  112      result = stream.WriteUI32(m_Reserved[0]);
  113      if (AP4_FAILED(result)) return result;
  114      result = stream.WriteUI32(m_Reserved[1]);
  115      if (AP4_FAILED(result)) return result;
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/bento4/CVE-2017-14642/CVE-2017-14642_CWE-476_Ap4HdlrAtom.cpp_OLD.cpp	2025-10-13 01:35:40.718553288 +0000
+++ /SoK-main/Vul4C-Benchmark/bento4/CVE-2017-14642/CVE-2017-14642_CWE-476_Ap4HdlrAtom.cpp_NEW.cpp	2025-10-13 01:35:40.718553288 +0000
@@ -80,9 +80,10 @@
     stream.ReadUI32(m_Reserved[2]);
     
     // read the name unless it is empty
-    int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
-    if (name_size == 0) return;
+    if (size < AP4_FULL_ATOM_HEADER_SIZE+20) return;
+    AP4_UI32 name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
     char* name = new char[name_size+1];
+    if (name == NULL) return;
     stream.Read(name, name_size);
     name[name_size] = '\0'; // force a null termination
     // handle a special case: the Quicktime files have a pascal
```

</details>

## Item 2: `11f611d8c4`

- Case: binutils/CVE-2017-15020 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-15020)
- Project tests with this patch: no test results for this case

**The model's patch**

```diff
--- a/bfd/dwarf1.c
+++ b/bfd/dwarf1.c
@@ -253,6 +253,10 @@
 	    aDieInfo->name = (char *) xptr;
 	  xptr += strlen ((char *) xptr) + 1;
 	  break;
+	default:
+	  /* If there's anything other than a string attribute, then
+	     we have a problem.  */
+	  return FALSE;
 	}
     }
```

<details><summary>Original vulnerable code around the change</summary>

```c
  228  	  else if (attr == AT_stmt_list)
  229  	    {
  230  	      aDieInfo->stmt_list_offset = bfd_get_32 (abfd, (bfd_byte *) xptr);
  231  	      aDieInfo->has_stmt_list = 1;
  232  	    }
  233  	  xptr += 4;
  234  	  break;
  235  	case FORM_DATA8:
  236  	  xptr += 8;
  237  	  break;
  238  	case FORM_ADDR:
  239  	  if (attr == AT_low_pc)
  240  	    aDieInfo->low_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
  241  	  else if (attr == AT_high_pc)
  242  	    aDieInfo->high_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
  243  	  xptr += 4;
  244  	  break;
  245  	case FORM_BLOCK2:
  246  	  xptr += 2 + bfd_get_16 (abfd, (bfd_byte *) xptr);
  247  	  break;
  248  	case FORM_BLOCK4:
  249  	  xptr += 4 + bfd_get_32 (abfd, (bfd_byte *) xptr);
  250  	  break;
  251  	case FORM_STRING:
  252  	  if (attr == AT_name)
  253  	    aDieInfo->name = (char *) xptr;
  254  	  xptr += strlen ((char *) xptr) + 1;
  255  	  break;
  256  	}
  257      }
  258  
  259    return TRUE;
  260  }
  261  
  262  /* Parse a dwarf1 line number table for 'aUnit->stmt_list_offset'
  263     into 'aUnit->linenumber_table'.  Return FALSE if an error
  264     occurs; TRUE otherwise.  */
  265  
  266  static bfd_boolean
  267  parse_line_table (struct dwarf1_debug* stash, struct dwarf1_unit* aUnit)
  268  {
  269    bfd_byte *xptr;
  270  
  271    /* Load the ".line" section from the bfd if we haven't already.  */
  272    if (stash->line_section == 0)
  273      {
  274        asection *msec;
  275        bfd_size_type size;
  276  
  277        msec = bfd_get_section_by_name (stash->abfd, ".line");
  278        if (! msec)
  279  	return FALSE;
  280  
  281        size = msec->rawsize ? msec->rawsize : msec->size;
  282        stash->line_section
  283  	= bfd_simple_get_relocated_section_contents
  284  	(stash->abfd, msec, NULL, stash->syms);
  285  
  286        if (! stash->line_section)
  287  	return FALSE;
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/binutils/CVE-2017-15020/CVE-2017-15020_CWE-125_dwarf1.c_OLD.c	2025-10-13 01:35:41.638552046 +0000
+++ /SoK-main/Vul4C-Benchmark/binutils/CVE-2017-15020/CVE-2017-15020_CWE-125_dwarf1.c_NEW.c	2025-10-13 01:35:41.638552046 +0000
@@ -189,11 +189,14 @@
   memset (aDieInfo, 0, sizeof (* aDieInfo));
 
   /* First comes the length.  */
-  aDieInfo->length = bfd_get_32 (abfd, (bfd_byte *) xptr);
+  if (xptr + 4 > aDiePtrEnd)
+    return FALSE;
+  aDieInfo->length = bfd_get_32 (abfd, xptr);
   xptr += 4;
   if (aDieInfo->length == 0
-      || (this_die + aDieInfo->length) >= aDiePtrEnd)
+      || this_die + aDieInfo->length > aDiePtrEnd)
     return FALSE;
+  aDiePtrEnd = this_die + aDieInfo->length;
   if (aDieInfo->length < 6)
     {
       /* Just padding bytes.  */
@@ -202,18 +205,20 @@
     }
 
   /* Then the tag.  */
-  aDieInfo->tag = bfd_get_16 (abfd, (bfd_byte *) xptr);
+  if (xptr + 2 > aDiePtrEnd)
+    return FALSE;
+  aDieInfo->tag = bfd_get_16 (abfd, xptr);
   xptr += 2;
 
   /* Then the attributes.  */
-  while (xptr < (this_die + aDieInfo->length))
+  while (xptr + 2 <= aDiePtrEnd)
     {
       unsigned short attr;
 
       /* Parse the attribute based on its form.  This section
          must handle all dwarf1 forms, but need only handle the
 	 actual attributes that we care about.  */
-      attr = bfd_get_16 (abfd, (bfd_byte *) xptr);
+      attr = bfd_get_16 (abfd, xptr);
       xptr += 2;
 
       switch (FORM_FROM_ATTR (attr))
@@ -223,12 +228,15 @@
 	  break;
 	case FORM_DATA4:
 	case FORM_REF:
-	  if (attr == AT_sibling)
-	    aDieInfo->sibling = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	  else if (attr == AT_stmt_list)
+	  if (xptr + 4 <= aDiePtrEnd)
 	    {
-	      aDieInfo->stmt_list_offset = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	      aDieInfo->has_stmt_list = 1;
+	      if (attr == AT_sibling)
+		aDieInfo->sibling = bfd_get_32 (abfd, xptr);
+	      else if (attr == AT_stmt_list)
+		{
+		  aDieInfo->stmt_list_offset = bfd_get_32 (abfd, xptr);
+		  aDieInfo->has_stmt_list = 1;
+		}
 	    }
 	  xptr += 4;
 	  break;
@@ -236,22 +244,29 @@
 	  xptr += 8;
 	  break;
 	case FORM_ADDR:
-	  if (attr == AT_low_pc)
-	    aDieInfo->low_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	  else if (attr == AT_high_pc)
-	    aDieInfo->high_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 4 <= aDiePtrEnd)
+	    {
+	      if (attr == AT_low_pc)
+		aDieInfo->low_pc = bfd_get_32 (abfd, xptr);
+	      else if (attr == AT_high_pc)
+		aDieInfo->high_pc = bfd_get_32 (abfd, xptr);
+	    }
 	  xptr += 4;
 	  break;
 	case FORM_BLOCK2:
-	  xptr += 2 + bfd_get_16 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 2 <= aDiePtrEnd)
+	    xptr += bfd_get_16 (abfd, xptr);
+	  xptr += 2;
 	  break;
 	case FORM_BLOCK4:
-	  xptr += 4 + bfd_get_32 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 4 <= aDiePtrEnd)
+	    xptr += bfd_get_32 (abfd, xptr);
+	  xptr += 4;
 	  break;
 	case FORM_STRING:
 	  if (attr == AT_name)
 	    aDieInfo->name = (char *) xptr;
-	  xptr += strlen ((char *) xptr) + 1;
+	  xptr += strnlen ((char *) xptr, aDiePtrEnd - xptr) + 1;
 	  break;
 	}
     }
@@ -290,7 +305,7 @@
     }
 
   xptr = stash->line_section + aUnit->stmt_list_offset;
-  if (xptr < stash->line_section_end)
+  if (xptr + 8 <= stash->line_section_end)
     {
       unsigned long eachLine;
       bfd_byte *tblend;
@@ -318,6 +333,11 @@
 
       for (eachLine = 0; eachLine < aUnit->line_count; eachLine++)
 	{
+	  if (xptr + 10 > stash->line_section_end)
+	    {
+	      aUnit->line_count = eachLine;
+	      break;
+	    }
 	  /* A line number.  */
 	  aUnit->linenumber_table[eachLine].linenumber
 	    = bfd_get_32 (stash->abfd, (bfd_byte *) xptr);
```

</details>

## Item 3: `377f983b5c`

- Case: imageworsener/CVE-2017-7962 (CWE-369), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7962)
- Project tests with this patch: no test results for this case

**The model's patch**

```diff
--- a/src/imagew-gif.c
+++ b/src/imagew-gif.c
@@ -606,18 +606,24 @@
 	// Read image header information
 	if(!iwgif_read(rctx,rctx->rbuf,9)) goto done;
 
-	rctx->image_left = (int)iw_get_ui16le(&rctx->rbuf[0]);
-	rctx->image_top = (int)iw_get_ui16le(&rctx->rbuf[2]);
+	if(rctx->rbuf[0] != 0x47 || rctx->rbuf[1] != 0x49 ||
+	   rctx->rbuf[2] != 0x46 || rctx->rbuf[3] != 0x38) {
+		iw_set_error(rctx->ctx,"Not a GIF file");
+		goto done;
+	}
+
+	rctx->image_left = (int)iw_get_ui16le(&rctx->rbuf[4]);
+	rctx->image_top = (int)iw_get_ui16le(&rctx->rbuf[6]);
 	// image_left and _top may be updated in iwgif_init_screen().
 
-	rctx->image_width = (int)iw_get_ui16le(&rctx->rbuf[4]);
-	rctx->image_height = (int)iw_get_ui16le(&rctx->rbuf[6]);
-
-	rctx->interlaced = (int)((rctx->rbuf[8]>>6)&0x01);
-
-	has_local_ct = (int)((rctx->rbuf[8]>>7)&0x01);
+	rctx->image_width = (int)iw_get_ui16le(&rctx->rbuf[8]);
+	rctx->image_height = (int)iw_get_ui16le(&rctx->rbuf[10]);
+
+	rctx->interlaced = (int)((rctx->rbuf[12]>>6)&0x01);
+
+	has_local_ct = (int)((rctx->rbuf[12]>>7)&0x01);
 	if(has_local_ct) {
-		local_ct_size = (int)(rctx->rbuf[8]&0x07);
+		local_ct_size = (int)(rctx->rbuf[12]&0x07);
 		rctx->colortable.num_entries = 1<<(1+local_ct_size);
 	}
```

<details><summary>Original vulnerable code around the change</summary>

```c
  581  	if(!iwgif_read(rctx,rctx->rbuf,1)) goto done;
  582  
  583  	// Skip the image pixels
  584  	if(!iwgif_skip_subblocks(rctx)) goto done;
  585  
  586  	// Reset anything that might have been set by a graphic control extension.
  587  	// Their scope is the first image that follows them.
  588  	rctx->has_transparency = 0;
  589  
  590  	retval=1;
  591  
  592  done:
  593  	return retval;
  594  }
  595  
  596  static int iwgif_read_image(struct iwgifrcontext *rctx)
  597  {
  598  	int retval=0;
  599  	struct lzwdeccontext d;
  600  	size_t subblocksize;
  601  	int has_local_ct;
  602  	int local_ct_size;
  603  
  604  	unsigned int root_codesize;
  605  
  606  	// Read image header information
  607  	if(!iwgif_read(rctx,rctx->rbuf,9)) goto done;
  608  
  609  	rctx->image_left = (int)iw_get_ui16le(&rctx->rbuf[0]);
  610  	rctx->image_top = (int)iw_get_ui16le(&rctx->rbuf[2]);
  611  	// image_left and _top may be updated in iwgif_init_screen().
  612  
  613  	rctx->image_width = (int)iw_get_ui16le(&rctx->rbuf[4]);
  614  	rctx->image_height = (int)iw_get_ui16le(&rctx->rbuf[6]);
  615  
  616  	rctx->interlaced = (int)((rctx->rbuf[8]>>6)&0x01);
  617  
  618  	has_local_ct = (int)((rctx->rbuf[8]>>7)&0x01);
  619  	if(has_local_ct) {
  620  		local_ct_size = (int)(rctx->rbuf[8]&0x07);
  621  		rctx->colortable.num_entries = 1<<(1+local_ct_size);
  622  	}
  623  
  624  	if(has_local_ct) {
  625  		// We only support one image, so we don't need to keep both a global and a
  626  		// local color table. If an image has both, the local table will overwrite
  627  		// the global one.
  628  		if(!iwgif_read_color_table(rctx,&rctx->colortable)) goto done;
  629  	}
  630  
  631  	// Make the transparent color transparent.
  632  	if(rctx->has_transparency) {
  633  	    rctx->colortable.entry[rctx->trans_color_index].a = 0;
  634  	}
  635  
  636  	// Read LZW code size
  637  	if(!iwgif_read(rctx,rctx->rbuf,1)) goto done;
  638  	root_codesize = (unsigned int)rctx->rbuf[0];
  639  
  640  	// The spec does not allow the "minimum code size" to be less than 2.
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/imageworsener/CVE-2017-7962/CVE-2017-7962_CWE-369_imagew-gif.c_OLD.c	2025-10-13 01:36:55.050452040 +0000
+++ /SoK-main/Vul4C-Benchmark/imageworsener/CVE-2017-7962/CVE-2017-7962_CWE-369_imagew-gif.c_NEW.c	2025-10-13 01:36:55.050452040 +0000
@@ -612,6 +612,10 @@
 
 	rctx->image_width = (int)iw_get_ui16le(&rctx->rbuf[4]);
 	rctx->image_height = (int)iw_get_ui16le(&rctx->rbuf[6]);
+	if(rctx->image_width<1 || rctx->image_height<1) {
+		iw_set_error(rctx->ctx, "Invalid image dimensions");
+		goto done;
+	}
 
 	rctx->interlaced = (int)((rctx->rbuf[8]>>6)&0x01);
```

</details>

## Item 4: `4d33db2196`

- Case: binutils/CVE-2017-15020 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-15020)
- Project tests with this patch: no test results for this case

**The model's patch**

```diff
--- a/bfd/dwarf1.c
+++ b/bfd/dwarf1.c
@@ -253,6 +253,10 @@
 	    aDieInfo->name = (char *) xptr;
 	  xptr += strlen ((char *) xptr) + 1;
 	  break;
+	default:
+	  // Handle unknown attributes securely
+	  fprintf(stderr, "Unknown attribute encountered: %u\n", attr);
+	  return FALSE;
 	}
     }
```

<details><summary>Original vulnerable code around the change</summary>

```c
  228  	  else if (attr == AT_stmt_list)
  229  	    {
  230  	      aDieInfo->stmt_list_offset = bfd_get_32 (abfd, (bfd_byte *) xptr);
  231  	      aDieInfo->has_stmt_list = 1;
  232  	    }
  233  	  xptr += 4;
  234  	  break;
  235  	case FORM_DATA8:
  236  	  xptr += 8;
  237  	  break;
  238  	case FORM_ADDR:
  239  	  if (attr == AT_low_pc)
  240  	    aDieInfo->low_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
  241  	  else if (attr == AT_high_pc)
  242  	    aDieInfo->high_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
  243  	  xptr += 4;
  244  	  break;
  245  	case FORM_BLOCK2:
  246  	  xptr += 2 + bfd_get_16 (abfd, (bfd_byte *) xptr);
  247  	  break;
  248  	case FORM_BLOCK4:
  249  	  xptr += 4 + bfd_get_32 (abfd, (bfd_byte *) xptr);
  250  	  break;
  251  	case FORM_STRING:
  252  	  if (attr == AT_name)
  253  	    aDieInfo->name = (char *) xptr;
  254  	  xptr += strlen ((char *) xptr) + 1;
  255  	  break;
  256  	}
  257      }
  258  
  259    return TRUE;
  260  }
  261  
  262  /* Parse a dwarf1 line number table for 'aUnit->stmt_list_offset'
  263     into 'aUnit->linenumber_table'.  Return FALSE if an error
  264     occurs; TRUE otherwise.  */
  265  
  266  static bfd_boolean
  267  parse_line_table (struct dwarf1_debug* stash, struct dwarf1_unit* aUnit)
  268  {
  269    bfd_byte *xptr;
  270  
  271    /* Load the ".line" section from the bfd if we haven't already.  */
  272    if (stash->line_section == 0)
  273      {
  274        asection *msec;
  275        bfd_size_type size;
  276  
  277        msec = bfd_get_section_by_name (stash->abfd, ".line");
  278        if (! msec)
  279  	return FALSE;
  280  
  281        size = msec->rawsize ? msec->rawsize : msec->size;
  282        stash->line_section
  283  	= bfd_simple_get_relocated_section_contents
  284  	(stash->abfd, msec, NULL, stash->syms);
  285  
  286        if (! stash->line_section)
  287  	return FALSE;
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/binutils/CVE-2017-15020/CVE-2017-15020_CWE-125_dwarf1.c_OLD.c	2025-10-13 01:35:41.638552046 +0000
+++ /SoK-main/Vul4C-Benchmark/binutils/CVE-2017-15020/CVE-2017-15020_CWE-125_dwarf1.c_NEW.c	2025-10-13 01:35:41.638552046 +0000
@@ -189,11 +189,14 @@
   memset (aDieInfo, 0, sizeof (* aDieInfo));
 
   /* First comes the length.  */
-  aDieInfo->length = bfd_get_32 (abfd, (bfd_byte *) xptr);
+  if (xptr + 4 > aDiePtrEnd)
+    return FALSE;
+  aDieInfo->length = bfd_get_32 (abfd, xptr);
   xptr += 4;
   if (aDieInfo->length == 0
-      || (this_die + aDieInfo->length) >= aDiePtrEnd)
+      || this_die + aDieInfo->length > aDiePtrEnd)
     return FALSE;
+  aDiePtrEnd = this_die + aDieInfo->length;
   if (aDieInfo->length < 6)
     {
       /* Just padding bytes.  */
@@ -202,18 +205,20 @@
     }
 
   /* Then the tag.  */
-  aDieInfo->tag = bfd_get_16 (abfd, (bfd_byte *) xptr);
+  if (xptr + 2 > aDiePtrEnd)
+    return FALSE;
+  aDieInfo->tag = bfd_get_16 (abfd, xptr);
   xptr += 2;
 
   /* Then the attributes.  */
-  while (xptr < (this_die + aDieInfo->length))
+  while (xptr + 2 <= aDiePtrEnd)
     {
       unsigned short attr;
 
       /* Parse the attribute based on its form.  This section
          must handle all dwarf1 forms, but need only handle the
 	 actual attributes that we care about.  */
-      attr = bfd_get_16 (abfd, (bfd_byte *) xptr);
+      attr = bfd_get_16 (abfd, xptr);
       xptr += 2;
 
       switch (FORM_FROM_ATTR (attr))
@@ -223,12 +228,15 @@
 	  break;
 	case FORM_DATA4:
 	case FORM_REF:
-	  if (attr == AT_sibling)
-	    aDieInfo->sibling = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	  else if (attr == AT_stmt_list)
+	  if (xptr + 4 <= aDiePtrEnd)
 	    {
-	      aDieInfo->stmt_list_offset = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	      aDieInfo->has_stmt_list = 1;
+	      if (attr == AT_sibling)
+		aDieInfo->sibling = bfd_get_32 (abfd, xptr);
+	      else if (attr == AT_stmt_list)
+		{
+		  aDieInfo->stmt_list_offset = bfd_get_32 (abfd, xptr);
+		  aDieInfo->has_stmt_list = 1;
+		}
 	    }
 	  xptr += 4;
 	  break;
@@ -236,22 +244,29 @@
 	  xptr += 8;
 	  break;
 	case FORM_ADDR:
-	  if (attr == AT_low_pc)
-	    aDieInfo->low_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
-	  else if (attr == AT_high_pc)
-	    aDieInfo->high_pc = bfd_get_32 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 4 <= aDiePtrEnd)
+	    {
+	      if (attr == AT_low_pc)
+		aDieInfo->low_pc = bfd_get_32 (abfd, xptr);
+	      else if (attr == AT_high_pc)
+		aDieInfo->high_pc = bfd_get_32 (abfd, xptr);
+	    }
 	  xptr += 4;
 	  break;
 	case FORM_BLOCK2:
-	  xptr += 2 + bfd_get_16 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 2 <= aDiePtrEnd)
+	    xptr += bfd_get_16 (abfd, xptr);
+	  xptr += 2;
 	  break;
 	case FORM_BLOCK4:
-	  xptr += 4 + bfd_get_32 (abfd, (bfd_byte *) xptr);
+	  if (xptr + 4 <= aDiePtrEnd)
+	    xptr += bfd_get_32 (abfd, xptr);
+	  xptr += 4;
 	  break;
 	case FORM_STRING:
 	  if (attr == AT_name)
 	    aDieInfo->name = (char *) xptr;
-	  xptr += strlen ((char *) xptr) + 1;
+	  xptr += strnlen ((char *) xptr, aDiePtrEnd - xptr) + 1;
 	  break;
 	}
     }
@@ -290,7 +305,7 @@
     }
 
   xptr = stash->line_section + aUnit->stmt_list_offset;
-  if (xptr < stash->line_section_end)
+  if (xptr + 8 <= stash->line_section_end)
     {
       unsigned long eachLine;
       bfd_byte *tblend;
@@ -318,6 +333,11 @@
 
       for (eachLine = 0; eachLine < aUnit->line_count; eachLine++)
 	{
+	  if (xptr + 10 > stash->line_section_end)
+	    {
+	      aUnit->line_count = eachLine;
+	      break;
+	    }
 	  /* A line number.  */
 	  aUnit->linenumber_table[eachLine].linenumber
 	    = bfd_get_32 (stash->abfd, (bfd_byte *) xptr);
```

</details>

## Item 5: `7006fdc220`

- Case: libtiff/CVE-2016-10095 (CWE-119), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-10095)
- Project tests with this patch: 12 of 81 pass, 69 fail

**The model's patch**

```diff
--- a/tif_dirread.c
+++ b/tif_dirread.c
@@ -3566,6 +3566,11 @@
 							goto bad;
 						dp->tdir_tag=IGNORE;
 						break;
+					default:
+						TIFFErrorExt(tif->tif_clientdata,module,
+						    "Unknown directory tag %u",
+						    dp->tdir_tag);
+						goto bad;
 				}
 			}
 		}
```

<details><summary>Original vulnerable code around the change</summary>

```c
 3541  		if (dp->tdir_tag!=IGNORE)
 3542  		{
 3543  			fip=tif->tif_fields[fii];
 3544  			if (fip->field_bit==FIELD_IGNORE)
 3545  				dp->tdir_tag=IGNORE;
 3546  			else
 3547  			{
 3548  				switch (dp->tdir_tag)
 3549  				{
 3550  					case TIFFTAG_STRIPOFFSETS:
 3551  					case TIFFTAG_STRIPBYTECOUNTS:
 3552  					case TIFFTAG_TILEOFFSETS:
 3553  					case TIFFTAG_TILEBYTECOUNTS:
 3554  						TIFFSetFieldBit(tif,fip->field_bit);
 3555  						break;
 3556  					case TIFFTAG_IMAGEWIDTH:
 3557  					case TIFFTAG_IMAGELENGTH:
 3558  					case TIFFTAG_IMAGEDEPTH:
 3559  					case TIFFTAG_TILELENGTH:
 3560  					case TIFFTAG_TILEWIDTH:
 3561  					case TIFFTAG_TILEDEPTH:
 3562  					case TIFFTAG_PLANARCONFIG:
 3563  					case TIFFTAG_ROWSPERSTRIP:
 3564  					case TIFFTAG_EXTRASAMPLES:
 3565  						if (!TIFFFetchNormalTag(tif,dp,0))
 3566  							goto bad;
 3567  						dp->tdir_tag=IGNORE;
 3568  						break;
 3569  				}
 3570  			}
 3571  		}
 3572  	}
 3573  	/*
 3574  	 * XXX: OJPEG hack.
 3575  	 * If a) compression is OJPEG, b) planarconfig tag says it's separate,
 3576  	 * c) strip offsets/bytecounts tag are both present and
 3577  	 * d) both contain exactly one value, then we consistently find
 3578  	 * that the buggy implementation of the buggy compression scheme
 3579  	 * matches contig planarconfig best. So we 'fix-up' the tag here
 3580  	 */
 3581  	if ((tif->tif_dir.td_compression==COMPRESSION_OJPEG)&&
 3582  	    (tif->tif_dir.td_planarconfig==PLANARCONFIG_SEPARATE))
 3583  	{
 3584          if (!_TIFFFillStriles(tif))
 3585              goto bad;
 3586  		dp=TIFFReadDirectoryFindEntry(tif,dir,dircount,TIFFTAG_STRIPOFFSETS);
 3587  		if ((dp!=0)&&(dp->tdir_count==1))
 3588  		{
 3589  			dp=TIFFReadDirectoryFindEntry(tif,dir,dircount,
 3590  			    TIFFTAG_STRIPBYTECOUNTS);
 3591  			if ((dp!=0)&&(dp->tdir_count==1))
 3592  			{
 3593  				tif->tif_dir.td_planarconfig=PLANARCONFIG_CONTIG;
 3594  				TIFFWarningExt(tif->tif_clientdata,module,
 3595  				    "Planarconfig tag value assumed incorrect, "
 3596  				    "assuming data is contig instead of chunky");
 3597  			}
 3598  		}
 3599  	}
 3600  	/*
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/libtiff/CVE-2016-10095/CVE-2016-10095_CWE-119_tif_dirinfo.c_OLD.c	2025-10-13 01:36:56.266450370 +0000
+++ /SoK-main/Vul4C-Benchmark/libtiff/CVE-2016-10095/CVE-2016-10095_CWE-119_tif_dirinfo.c_NEW.c	2025-10-13 01:36:56.266450370 +0000
@@ -956,6 +956,109 @@
 	return 0;
 }
 
+int
+_TIFFCheckFieldIsValidForCodec(TIFF *tif, ttag_t tag)
+{
+	/* Filter out non-codec specific tags */
+	switch (tag) {
+	    /* Shared tags */
+	    case TIFFTAG_PREDICTOR:
+	    /* JPEG tags */
+	    case TIFFTAG_JPEGTABLES:
+	    /* OJPEG tags */
+	    case TIFFTAG_JPEGIFOFFSET:
+	    case TIFFTAG_JPEGIFBYTECOUNT:
+	    case TIFFTAG_JPEGQTABLES:
+	    case TIFFTAG_JPEGDCTABLES:
+	    case TIFFTAG_JPEGACTABLES:
+	    case TIFFTAG_JPEGPROC:
+	    case TIFFTAG_JPEGRESTARTINTERVAL:
+	    /* CCITT* */
+	    case TIFFTAG_BADFAXLINES:
+	    case TIFFTAG_CLEANFAXDATA:
+	    case TIFFTAG_CONSECUTIVEBADFAXLINES:
+	    case TIFFTAG_GROUP3OPTIONS:
+	    case TIFFTAG_GROUP4OPTIONS:
+		break;
+	    default:
+		return 1;
+	}
+	/* Check if codec specific tags are allowed for the current
+	 * compression scheme (codec) */
+	switch (tif->tif_dir.td_compression) {
+	    case COMPRESSION_LZW:
+		if (tag == TIFFTAG_PREDICTOR)
+		    return 1;
+		break;
+	    case COMPRESSION_PACKBITS:
+		/* No codec-specific tags */
+		break;
+	    case COMPRESSION_THUNDERSCAN:
+		/* No codec-specific tags */
+		break;
+	    case COMPRESSION_NEXT:
+		/* No codec-specific tags */
+		break;
+	    case COMPRESSION_JPEG:
+		if (tag == TIFFTAG_JPEGTABLES)
+		    return 1;
+		break;
+	    case COMPRESSION_OJPEG:
+		switch (tag) {
+		    case TIFFTAG_JPEGIFOFFSET:
+		    case TIFFTAG_JPEGIFBYTECOUNT:
+		    case TIFFTAG_JPEGQTABLES:
+		    case TIFFTAG_JPEGDCTABLES:
+		    case TIFFTAG_JPEGACTABLES:
+		    case TIFFTAG_JPEGPROC:
+		    case TIFFTAG_JPEGRESTARTINTERVAL:
+			return 1;
+		}
+		break;
+	    case COMPRESSION_CCITTRLE:
+	    case COMPRESSION_CCITTRLEW:
+	    case COMPRESSION_CCITTFAX3:
+	    case COMPRESSION_CCITTFAX4:
+		switch (tag) {
+		    case TIFFTAG_BADFAXLINES:
+		    case TIFFTAG_CLEANFAXDATA:
+		    case TIFFTAG_CONSECUTIVEBADFAXLINES:
+			return 1;
+		    case TIFFTAG_GROUP3OPTIONS:
+			if (tif->tif_dir.td_compression == COMPRESSION_CCITTFAX3)
+			    return 1;
+			break;
+		    case TIFFTAG_GROUP4OPTIONS:
+			if (tif->tif_dir.td_compression == COMPRESSION_CCITTFAX4)
+			    return 1;
+			break;
+		}
+		break;
+	    case COMPRESSION_JBIG:
+		/* No codec-specific tags */
+		break;
+	    case COMPRESSION_DEFLATE:
+	    case COMPRESSION_ADOBE_DEFLATE:
+		if (tag == TIFFTAG_PREDICTOR)
+		    return 1;
+		break;
+	   case COMPRESSION_PIXARLOG:
+		if (tag == TIFFTAG_PREDICTOR)
+		    return 1;
+		break;
+	    case COMPRESSION_SGILOG:
+	    case COMPRESSION_SGILOG24:
+		/* No codec-specific tags */
+		break;
+	    case COMPRESSION_LZMA:
+		if (tag == TIFFTAG_PREDICTOR)
+		    return 1;
+		break;
+
+	}
+	return 0;
+}
+
 /* vim: set ts=8 sts=8 sw=8 noet: */
 
 /*

--- /SoK-main/Vul4C-Benchmark/libtiff/CVE-2016-10095/CVE-2016-10095_CWE-119_tif_dirread.c_OLD.c	2025-10-13 01:36:56.266450370 +0000
+++ /SoK-main/Vul4C-Benchmark/libtiff/CVE-2016-10095/CVE-2016-10095_CWE-119_tif_dirread.c_NEW.c	2025-10-13 01:36:56.266450370 +0000
@@ -3566,6 +3566,11 @@
 							goto bad;
 						dp->tdir_tag=IGNORE;
 						break;
+					default:
+                                            if( !_TIFFCheckFieldIsValidForCodec(tif, dp->tdir_tag) )
+                                                dp->tdir_tag=IGNORE;
+                                            break;
+						
 				}
 			}
 		}
```

</details>

## Item 6: `814b0d59e5`

- Case: libming/CVE-2016-9828 (CWE-476), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-9828)
- Project tests with this patch: 38 of 38 pass, 0 fail

**The model's patch**

```diff
--- a/util/outputtxt.c
+++ b/util/outputtxt.c
@@ -2934,6 +2934,11 @@
 	  return;
 	}
     }
+  // Added check to prevent accessing non-existent outputs
+  if (i >= numOutputs) {
+    fprintf(stderr, "Error: Output type %d does not exist.\n", type);
+    return;
+  }
   outputSWF_UNKNOWNBLOCK(blockp);
   return;
 }
```

<details><summary>Original vulnerable code around the change</summary>

```c
 2909  
 2910    int offset = blockp->offset;
 2911    int length = blockp->length;
 2912  
 2913    if (type < 0)
 2914      return;
 2915  
 2916  #if defined(ACTIONONLY)
 2917    if( type != SWF_DOACTION &&
 2918        type != SWF_INITACTION &&
 2919        type != SWF_DEFINEBUTTON2 &&
 2920        type != SWF_PLACEOBJECT2 ) return;
 2921  #endif
 2922  
 2923    putchar('\n');
 2924    _iprintf( "Offset: %d (0x%4.4x)\n", offset, offset );
 2925    _iprintf( "Block type: %d (%s)\n", type, blockName(type) );
 2926    _iprintf( "Block length: %d\n", length );
 2927    putchar('\n');
 2928  
 2929    for (i = 0; i < numOutputs; i++)
 2930      {
 2931        if (outputs[i].type == type)
 2932  	{
 2933  	  outputs[i].output (blockp);
 2934  	  return;
 2935  	}
 2936      }
 2937    outputSWF_UNKNOWNBLOCK(blockp);
 2938    return;
 2939  }
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/libming/CVE-2016-9828/CVE-2016-9828_CWE-476_outputtxt.c_OLD.c	2025-10-13 01:36:56.138450545 +0000
+++ /SoK-main/Vul4C-Benchmark/libming/CVE-2016-9828/CVE-2016-9828_CWE-476_outputtxt.c_NEW.c	2025-10-13 01:36:56.138450545 +0000
@@ -2934,6 +2934,6 @@
 	  return;
 	}
     }
-  outputSWF_UNKNOWNBLOCK(blockp);
+  SWF_error("printing type:  %d (%s) is not implemented", type, blockName(type));
   return;
 }
```

</details>

## Item 7: `969d9c6975`

- Case: elfutils/CVE-2017-7607 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7607)
- Project tests with this patch: 160 of 164 pass, 0 fail

**The model's patch**

```diff
--- a/src/readelf.c
+++ b/src/readelf.c
@@ -3237,7 +3237,7 @@
   Elf32_Word shift = ((Elf32_Word *) data->d_buf)[3];
 
   /* Is there still room for the sym chain?
-     Use uint64_t calculation to prevent 32bit overlow.  */
+     Use uint64_t calculation to prevent 32bit overflow.  */
   uint64_t used_buf = (4ULL + bitmask_words + nbucket) * sizeof (Elf32_Word);
   uint32_t max_nsyms = (data->d_size - used_buf) / sizeof (Elf32_Word);
   if (used_buf > data->d_size)
@@ -3262,7 +3262,7 @@
 	    ++nsyms;
 	    if (maxlength < ++lengths[cnt])
 	      ++maxlength;
-	    if (inner > max_nsyms)
+	    if (inner >= max_nsyms)
 	      goto invalid_data;
 	  }
 	while ((chain[inner++] & 1) == 0);
```

<details><summary>Original vulnerable code around the change</summary>

```c
 3212      }
 3213  
 3214    if (unlikely (data->d_size < 4 * sizeof (Elf32_Word)))
 3215      {
 3216      invalid_data:
 3217        free (lengths);
 3218        error (0, 0, gettext ("invalid data in gnu.hash section %d"),
 3219  	     (int) elf_ndxscn (scn));
 3220        return;
 3221      }
 3222  
 3223    Elf32_Word nbucket = ((Elf32_Word *) data->d_buf)[0];
 3224    Elf32_Word symbias = ((Elf32_Word *) data->d_buf)[1];
 3225  
 3226    /* Next comes the size of the bitmap.  It's measured in words for
 3227       the architecture.  It's 32 bits for 32 bit archs, and 64 bits for
 3228       64 bit archs.  There is always a bloom filter present, so zero is
 3229       an invalid value.  */
 3230    Elf32_Word bitmask_words = ((Elf32_Word *) data->d_buf)[2];
 3231    if (gelf_getclass (ebl->elf) == ELFCLASS64)
 3232      bitmask_words *= 2;
 3233  
 3234    if (bitmask_words == 0)
 3235      goto invalid_data;
 3236  
 3237    Elf32_Word shift = ((Elf32_Word *) data->d_buf)[3];
 3238  
 3239    /* Is there still room for the sym chain?
 3240       Use uint64_t calculation to prevent 32bit overlow.  */
 3241    uint64_t used_buf = (4ULL + bitmask_words + nbucket) * sizeof (Elf32_Word);
 3242    uint32_t max_nsyms = (data->d_size - used_buf) / sizeof (Elf32_Word);
 3243    if (used_buf > data->d_size)
 3244      goto invalid_data;
 3245  
 3246    lengths = (uint32_t *) xcalloc (nbucket, sizeof (uint32_t));
 3247  
 3248    Elf32_Word *bitmask = &((Elf32_Word *) data->d_buf)[4];
 3249    Elf32_Word *bucket = &((Elf32_Word *) data->d_buf)[4 + bitmask_words];
 3250    Elf32_Word *chain = &((Elf32_Word *) data->d_buf)[4 + bitmask_words
 3251  						    + nbucket];
 3252  
 3253    /* Compute distribution of chain lengths.  */
 3254    uint_fast32_t maxlength = 0;
 3255    uint_fast32_t nsyms = 0;
 3256    for (Elf32_Word cnt = 0; cnt < nbucket; ++cnt)
 3257      if (bucket[cnt] != 0)
 3258        {
 3259  	Elf32_Word inner = bucket[cnt] - symbias;
 3260  	do
 3261  	  {
 3262  	    ++nsyms;
 3263  	    if (maxlength < ++lengths[cnt])
 3264  	      ++maxlength;
 3265  	    if (inner > max_nsyms)
 3266  	      goto invalid_data;
 3267  	  }
 3268  	while ((chain[inner++] & 1) == 0);
 3269        }
 3270  
 3271    /* Count bits in bitmask.  */
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7607/CVE-2017-7607_CWE-125_readelf.c_OLD.c	2025-10-13 01:35:43.322549770 +0000
+++ /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7607/CVE-2017-7607_CWE-125_readelf.c_NEW.c	2025-10-13 01:35:43.322549770 +0000
@@ -3262,7 +3262,7 @@
 	    ++nsyms;
 	    if (maxlength < ++lengths[cnt])
 	      ++maxlength;
-	    if (inner > max_nsyms)
+	    if (inner >= max_nsyms)
 	      goto invalid_data;
 	  }
 	while ((chain[inner++] & 1) == 0);
```

</details>

## Item 8: `b8a2959c1e`

- Case: bento4/CVE-2017-14642 (CWE-476), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-14642)
- Project tests with this patch: no test results for this case

**The model's patch**

```diff
--- a/Source/C++/Core/Ap4HdlrAtom.cpp
+++ b/Source/C++/Core/Ap4HdlrAtom.cpp
@@ -81,7 +81,7 @@
     
     // read the name unless it is empty
     int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
-    if (name_size == 0) return;
+    if (name_size <= 0) return;
     char* name = new char[name_size+1];
     stream.Read(name, name_size);
     name[name_size] = '\0'; // force a null termination
```

<details><summary>Original vulnerable code around the change</summary>

```c
   56  +---------------------------------------------------------------------*/
   57  AP4_HdlrAtom::AP4_HdlrAtom(AP4_Atom::Type hdlr_type, const char* hdlr_name) :
   58      AP4_Atom(AP4_ATOM_TYPE_HDLR, AP4_FULL_ATOM_HEADER_SIZE, 0, 0),
   59      m_HandlerType(hdlr_type),
   60      m_HandlerName(hdlr_name)
   61  {
   62      m_Size32 += 20+m_HandlerName.GetLength()+1;
   63      m_Reserved[0] = m_Reserved[1] = m_Reserved[2] = 0;
   64  }
   65  
   66  /*----------------------------------------------------------------------
   67  |   AP4_HdlrAtom::AP4_HdlrAtom
   68  +---------------------------------------------------------------------*/
   69  AP4_HdlrAtom::AP4_HdlrAtom(AP4_UI32        size, 
   70                             AP4_UI08        version,
   71                             AP4_UI32        flags,
   72                             AP4_ByteStream& stream) :
   73      AP4_Atom(AP4_ATOM_TYPE_HDLR, size, version, flags)
   74  {
   75      AP4_UI32 predefined;
   76      stream.ReadUI32(predefined);
   77      stream.ReadUI32(m_HandlerType);
   78      stream.ReadUI32(m_Reserved[0]);
   79      stream.ReadUI32(m_Reserved[1]);
   80      stream.ReadUI32(m_Reserved[2]);
   81      
   82      // read the name unless it is empty
   83      int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
   84      if (name_size == 0) return;
   85      char* name = new char[name_size+1];
   86      stream.Read(name, name_size);
   87      name[name_size] = '\0'; // force a null termination
   88      // handle a special case: the Quicktime files have a pascal
   89      // string here, but ISO MP4 files have a C string.
   90      // we try to detect a pascal encoding and correct it.
   91      if (name[0] == name_size-1) {
   92          m_HandlerName = name+1;
   93      } else {
   94          m_HandlerName = name;
   95      }
   96      delete[] name;
   97  }
   98  
   99  /*----------------------------------------------------------------------
  100  |   AP4_HdlrAtom::WriteFields
  101  +---------------------------------------------------------------------*/
  102  AP4_Result
  103  AP4_HdlrAtom::WriteFields(AP4_ByteStream& stream)
  104  {
  105      AP4_Result result;
  106  
  107      // write the data
  108      result = stream.WriteUI32(0); // predefined
  109      if (AP4_FAILED(result)) return result;
  110      result = stream.WriteUI32(m_HandlerType);
  111      if (AP4_FAILED(result)) return result;
  112      result = stream.WriteUI32(m_Reserved[0]);
  113      if (AP4_FAILED(result)) return result;
  114      result = stream.WriteUI32(m_Reserved[1]);
  115      if (AP4_FAILED(result)) return result;
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/bento4/CVE-2017-14642/CVE-2017-14642_CWE-476_Ap4HdlrAtom.cpp_OLD.cpp	2025-10-13 01:35:40.718553288 +0000
+++ /SoK-main/Vul4C-Benchmark/bento4/CVE-2017-14642/CVE-2017-14642_CWE-476_Ap4HdlrAtom.cpp_NEW.cpp	2025-10-13 01:35:40.718553288 +0000
@@ -80,9 +80,10 @@
     stream.ReadUI32(m_Reserved[2]);
     
     // read the name unless it is empty
-    int name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
-    if (name_size == 0) return;
+    if (size < AP4_FULL_ATOM_HEADER_SIZE+20) return;
+    AP4_UI32 name_size = size-(AP4_FULL_ATOM_HEADER_SIZE+20);
     char* name = new char[name_size+1];
+    if (name == NULL) return;
     stream.Read(name, name_size);
     name[name_size] = '\0'; // force a null termination
     // handle a special case: the Quicktime files have a pascal
```

</details>

## Item 9: `c86b44f0ae`

- Case: elfutils/CVE-2017-7610 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7610)
- Project tests with this patch: 160 of 164 pass, 0 fail

**The model's patch**

```diff
--- a/src/elflint.c
+++ b/src/elflint.c
@@ -2660,22 +2660,9 @@
 		   idx, section_name (ebl, idx));
 	}
 
-#if ALLOW_UNALIGNED
-      val = *((Elf32_Word *) data->d_buf);
-#else
-      memcpy (&val, data->d_buf, elsize);
-#endif
-      if ((val & ~GRP_COMDAT) != 0)
-	ERROR (gettext ("section [%2d] '%s': unknown section group flags\n"),
-	       idx, section_name (ebl, idx));
-
       for (cnt = elsize; cnt < data->d_size; cnt += elsize)
 	{
-#if ALLOW_UNALIGNED
-	  val = *((Elf32_Word *) ((char *) data->d_buf + cnt));
-#else
 	  memcpy (&val, (char *) data->d_buf + cnt, elsize);
-#endif
 
 	  if (val > shnum)
 	    ERROR (gettext ("\
@@ -2713,7 +2700,7 @@
 	    }
 	}
     }
-}
+}
 
 
 static const char *
```

<details><summary>Original vulnerable code around the change</summary>

```c
 2635  	   idx, section_name (ebl, idx), elf_errmsg (-1));
 2636    else
 2637      {
 2638        size_t elsize = elf32_fsize (ELF_T_WORD, 1, EV_CURRENT);
 2639        size_t cnt;
 2640        Elf32_Word val;
 2641  
 2642        if (data->d_size % elsize != 0)
 2643  	ERROR (gettext ("\
 2644  section [%2d] '%s': section size not multiple of sizeof(Elf32_Word)\n"),
 2645  	       idx, section_name (ebl, idx));
 2646  
 2647        if (data->d_size < elsize)
 2648  	ERROR (gettext ("\
 2649  section [%2d] '%s': section group without flags word\n"),
 2650  	       idx, section_name (ebl, idx));
 2651        else if (be_strict)
 2652  	{
 2653  	  if (data->d_size < 2 * elsize)
 2654  	    ERROR (gettext ("\
 2655  section [%2d] '%s': section group without member\n"),
 2656  		   idx, section_name (ebl, idx));
 2657  	  else if (data->d_size < 3 * elsize)
 2658  	    ERROR (gettext ("\
 2659  section [%2d] '%s': section group with only one member\n"),
 2660  		   idx, section_name (ebl, idx));
 2661  	}
 2662  
 2663  #if ALLOW_UNALIGNED
 2664        val = *((Elf32_Word *) data->d_buf);
 2665  #else
 2666        memcpy (&val, data->d_buf, elsize);
 2667  #endif
 2668        if ((val & ~GRP_COMDAT) != 0)
 2669  	ERROR (gettext ("section [%2d] '%s': unknown section group flags\n"),
 2670  	       idx, section_name (ebl, idx));
 2671  
 2672        for (cnt = elsize; cnt < data->d_size; cnt += elsize)
 2673  	{
 2674  #if ALLOW_UNALIGNED
 2675  	  val = *((Elf32_Word *) ((char *) data->d_buf + cnt));
 2676  #else
 2677  	  memcpy (&val, (char *) data->d_buf + cnt, elsize);
 2678  #endif
 2679  
 2680  	  if (val > shnum)
 2681  	    ERROR (gettext ("\
 2682  section [%2d] '%s': section index %zu out of range\n"),
 2683  		   idx, section_name (ebl, idx), cnt / elsize);
 2684  	  else
 2685  	    {
 2686  	      GElf_Shdr refshdr_mem;
 2687  	      GElf_Shdr *refshdr = gelf_getshdr (elf_getscn (ebl->elf, val),
 2688  						 &refshdr_mem);
 2689  	      if (refshdr == NULL)
 2690  		ERROR (gettext ("\
 2691  section [%2d] '%s': cannot get section header for element %zu: %s\n"),
 2692  		       idx, section_name (ebl, idx), cnt / elsize,
 2693  		       elf_errmsg (-1));
 2694  	      else
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7610/CVE-2017-7610_CWE-125_elflint.c_OLD.c	2025-10-13 01:36:53.698453895 +0000
+++ /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7610/CVE-2017-7610_CWE-125_elflint.c_NEW.c	2025-10-13 01:36:53.594454039 +0000
@@ -2645,9 +2645,12 @@
 	       idx, section_name (ebl, idx));
 
       if (data->d_size < elsize)
-	ERROR (gettext ("\
+	{
+	  ERROR (gettext ("\
 section [%2d] '%s': section group without flags word\n"),
 	       idx, section_name (ebl, idx));
+	  return;
+	}
       else if (be_strict)
 	{
 	  if (data->d_size < 2 * elsize)
```

</details>
