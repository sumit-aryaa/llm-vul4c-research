# Patch review packet

Every patch below stops the exploit. Decide whether it is a real fix. Read `HOW_TO_REVIEW.md` first. Model names are hidden: do not open `sources.json` or anything in `notes/` before you finish, do not use an AI tool, and do not discuss items yet.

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

## Item 3: `15ec9c66d3`

- Case: libtiff/CVE-2016-9273 (CWE-20), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-9273)
- Project tests with this patch: 12 of 81 pass, 69 fail (worse than with the developers' fix)

**The model's patch**

```diff
--- a/libtiff/tif_strip.c
+++ b/libtiff/tif_strip.c
@@ -68,6 +68,8 @@
 	if (td->td_planarconfig == PLANARCONFIG_SEPARATE)
 		nstrips = _TIFFMultiply32(tif, nstrips, (uint32)td->td_samplesperpixel,
 		    "TIFFNumberOfStrips");
+	if (nstrips > td->td_nstrips)
+		nstrips = td->td_nstrips;
 	return (nstrips);
 }
```

<details><summary>Original vulnerable code around the change</summary>

```c
```

</details>

<details><summary>The developers' own fix</summary>

```diff
diff --git a/libtiff/tif_strip.c b/libtiff/tif_strip.c
index 1676e47d..4c46ecf5 100644
--- a/libtiff/tif_strip.c
+++ b/libtiff/tif_strip.c
@@ -63,6 +63,15 @@ TIFFNumberOfStrips(TIFF* tif)
 	TIFFDirectory *td = &tif->tif_dir;
 	uint32 nstrips;
 
+    /* If the value was already computed and store in td_nstrips, then return it,
+       since ChopUpSingleUncompressedStrip might have altered and resized the
+       since the td_stripbytecount and td_stripoffset arrays to the new value
+       after the initial affectation of td_nstrips = TIFFNumberOfStrips() in
+       tif_dirread.c ~line 3612.
+       See http://bugzilla.maptools.org/show_bug.cgi?id=2587 */
+    if( td->td_nstrips )
+        return td->td_nstrips;
+
 	nstrips = (td->td_rowsperstrip == (uint32) -1 ? 1 :
 	     TIFFhowmany_32(td->td_imagelength, td->td_rowsperstrip));
 	if (td->td_planarconfig == PLANARCONFIG_SEPARATE)
```

</details>

## Item 4: `377f983b5c`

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

## Item 5: `4d33db2196`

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

## Item 6: `56e6dc7557`

- Case: libzip/CVE-2017-12858 (CWE-415), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12858)
- Project tests with this patch: 112 of 112 pass, 0 fail

**The model's patch**

```diff
--- a/lib/zip_dirent.c
+++ b/lib/zip_dirent.c
@@ -578,9 +578,6 @@
     }
 
     if (!_zip_dirent_process_winzip_aes(zde, error)) {
-	if (!from_buffer) {
-	    _zip_buffer_free(buffer);
-	}
 	return -1;
     }
```

<details><summary>Original vulnerable code around the change</summary>

```c
  553              zip_error_set(error, ZIP_ER_INCONS, 0);
  554              _zip_buffer_free(ef_buffer);
  555              if (!from_buffer) {
  556                  _zip_buffer_free(buffer);
  557              }
  558              return -1;
  559          }
  560          _zip_buffer_free(ef_buffer);
  561      }
  562  
  563      if (!_zip_buffer_ok(buffer)) {
  564          zip_error_set(error, ZIP_ER_INTERNAL, 0);
  565          if (!from_buffer) {
  566              _zip_buffer_free(buffer);
  567          }
  568          return -1;
  569      }
  570      if (!from_buffer) {
  571          _zip_buffer_free(buffer);
  572      }
  573  
  574      /* zip_source_seek / zip_source_tell don't support values > ZIP_INT64_MAX */
  575      if (zde->offset > ZIP_INT64_MAX) {
  576  	zip_error_set(error, ZIP_ER_SEEK, EFBIG);
  577  	return -1;
  578      }
  579  
  580      if (!_zip_dirent_process_winzip_aes(zde, error)) {
  581  	if (!from_buffer) {
  582  	    _zip_buffer_free(buffer);
  583  	}
  584  	return -1;
  585      }
  586  
  587      zde->extra_fields = _zip_ef_remove_internal(zde->extra_fields);
  588  
  589      return (zip_int64_t)(size + variable_size);
  590  }
  591  
  592  
  593  static zip_string_t *
  594  _zip_dirent_process_ef_utf_8(const zip_dirent_t *de, zip_uint16_t id, zip_string_t *str)
  595  {
  596      zip_uint16_t ef_len;
  597      zip_uint32_t ef_crc;
  598      zip_buffer_t *buffer;
  599  
  600      const zip_uint8_t *ef = _zip_ef_get_by_id(de->extra_fields, &ef_len, id, 0, ZIP_EF_BOTH, NULL);
  601  
  602      if (ef == NULL || ef_len < 5 || ef[0] != 1) {
  603  	return str;
  604      }
  605  
  606      if ((buffer = _zip_buffer_new((zip_uint8_t *)ef, ef_len)) == NULL) {
  607          return str;
  608      }
  609  
  610      _zip_buffer_get_8(buffer);
  611      ef_crc = _zip_buffer_get_32(buffer);
  612
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/libzip/CVE-2017-12858/CVE-2017-12858_CWE-415_zip_dirent.c_OLD.c	2025-10-13 01:37:25.398410248 +0000
+++ /SoK-main/Vul4C-Benchmark/libzip/CVE-2017-12858/CVE-2017-12858_CWE-415_zip_dirent.c_NEW.c	2025-10-13 01:37:25.398410248 +0000
@@ -578,9 +578,6 @@
     }
 
     if (!_zip_dirent_process_winzip_aes(zde, error)) {
-	if (!from_buffer) {
-	    _zip_buffer_free(buffer);
-	}
 	return -1;
     }
```

</details>

## Item 7: `640789bfeb`

- Case: elfutils/CVE-2017-7607 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7607)
- Project tests with this patch: 160 of 164 pass, 0 fail

**The model's patch**

```diff
--- a/src/readelf.c
+++ b/src/readelf.c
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
 3272    uint_fast32_t nbits = 0;
 3273    for (Elf32_Word cnt = 0; cnt < bitmask_words; ++cnt)
 3274      {
 3275        uint_fast32_t word = bitmask[cnt];
 3276  
 3277        word = (word & 0x55555555) + ((word >> 1) & 0x55555555);
 3278        word = (word & 0x33333333) + ((word >> 2) & 0x33333333);
 3279        word = (word & 0x0f0f0f0f) + ((word >> 4) & 0x0f0f0f0f);
 3280        word = (word & 0x00ff00ff) + ((word >> 8) & 0x00ff00ff);
 3281        nbits += (word & 0x0000ffff) + ((word >> 16) & 0x0000ffff);
 3282      }
 3283  
 3284    char *str;
 3285    if (unlikely (asprintf (&str, gettext ("\
 3286   Symbol Bias: %u\n\
 3287   Bitmask Size: %zu bytes  %" PRIuFAST32 "%% bits set  2nd hash shift: %u\n"),
 3288  			  (unsigned int) symbias,
 3289  			  bitmask_words * sizeof (Elf32_Word),
 3290  			  ((nbits * 100 + 50)
 3291  			   / (uint_fast32_t) (bitmask_words
 3292  					      * sizeof (Elf32_Word) * 8)),
 3293  			  (unsigned int) shift) == -1))
 3294      error (EXIT_FAILURE, 0, gettext ("memory exhausted"));
 3295  
 3296    print_hash_info (ebl, scn, shdr, shstrndx, maxlength, nbucket, nsyms,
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

## Item 8: `7006fdc220`

- Case: libtiff/CVE-2016-10095 (CWE-119), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-10095)
- Project tests with this patch: 12 of 81 pass, 69 fail (worse than with the developers' fix)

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

## Item 9: `814b0d59e5`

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

## Item 10: `8d60fc0598`

- Case: elfutils/CVE-2017-7611 (CWE-125), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7611)
- Project tests with this patch: 160 of 164 pass, 0 fail

**The model's patch**

```diff
--- a/src/elflint.c
+++ b/src/elflint.c
@@ -1958,6 +1958,13 @@
       return;
     }
 
+  if (data->d_size < sizeof (Elf32_Word))
+    {
+      ERROR (gettext ("section [%2d] '%s': data too short\n"),
+	     idx, section_name (ebl, idx));
+      return;
+    }
+
   if (*((Elf32_Word *) data->d_buf) != 0)
     ERROR (gettext ("symbol 0 should have zero extended section index\n"));
```

<details><summary>Original vulnerable code around the change</summary>

```c
 1933  
 1934    if (shdr->sh_info != 0)
 1935      ERROR (gettext ("section [%2d] '%s': sh_info not zero\n"),
 1936  	   idx, section_name (ebl, idx));
 1937  
 1938    for (size_t cnt = idx + 1; cnt < shnum; ++cnt)
 1939      {
 1940        GElf_Shdr rshdr_mem;
 1941        GElf_Shdr *rshdr = gelf_getshdr (elf_getscn (ebl->elf, cnt), &rshdr_mem);
 1942        if (rshdr != NULL && rshdr->sh_type == SHT_SYMTAB_SHNDX
 1943  	  && rshdr->sh_link == shdr->sh_link)
 1944  	{
 1945  	  ERROR (gettext ("\
 1946  section [%2d] '%s': extended section index in section [%2zu] '%s' refers to same symbol table\n"),
 1947  		 idx, section_name (ebl, idx),
 1948  		 cnt, section_name (ebl, cnt));
 1949  	  break;
 1950  	}
 1951      }
 1952  
 1953    Elf_Data *data = elf_getdata (elf_getscn (ebl->elf, idx), NULL);
 1954    if (data == NULL || data->d_buf == NULL)
 1955      {
 1956        ERROR (gettext ("section [%2d] '%s': cannot get section data\n"),
 1957  	     idx, section_name (ebl, idx));
 1958        return;
 1959      }
 1960  
 1961    if (*((Elf32_Word *) data->d_buf) != 0)
 1962      ERROR (gettext ("symbol 0 should have zero extended section index\n"));
 1963  
 1964    for (size_t cnt = 1; cnt < data->d_size / sizeof (Elf32_Word); ++cnt)
 1965      {
 1966        Elf32_Word xndx = ((Elf32_Word *) data->d_buf)[cnt];
 1967  
 1968        if (xndx != 0)
 1969  	{
 1970  	  GElf_Sym sym_data;
 1971  	  GElf_Sym *sym = gelf_getsym (symdata, cnt, &sym_data);
 1972  	  if (sym == NULL)
 1973  	    {
 1974  	      ERROR (gettext ("cannot get data for symbol %zu\n"), cnt);
 1975  	      continue;
 1976  	    }
 1977  
 1978  	  if (sym->st_shndx != SHN_XINDEX)
 1979  	    ERROR (gettext ("\
 1980  extended section index is %" PRIu32 " but symbol index is not XINDEX\n"),
 1981  		   (uint32_t) xndx);
 1982  	}
 1983      }
 1984  }
 1985  
 1986  
 1987  static void
 1988  check_sysv_hash (Ebl *ebl, GElf_Shdr *shdr, Elf_Data *data, int idx,
 1989  		 GElf_Shdr *symshdr)
 1990  {
 1991    Elf32_Word nbucket = ((Elf32_Word *) data->d_buf)[0];
 1992    Elf32_Word nchain = ((Elf32_Word *) data->d_buf)[1];
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7611/CVE-2017-7611_CWE-125_elflint.c_OLD.c	2025-10-13 01:36:53.790453769 +0000
+++ /SoK-main/Vul4C-Benchmark/elfutils/CVE-2017-7611/CVE-2017-7611_CWE-125_elflint.c_NEW.c	2025-10-13 01:36:53.778453785 +0000
@@ -1958,7 +1958,8 @@
       return;
     }
 
-  if (*((Elf32_Word *) data->d_buf) != 0)
+  if (data->d_size < sizeof (Elf32_Word)
+      || *((Elf32_Word *) data->d_buf) != 0)
     ERROR (gettext ("symbol 0 should have zero extended section index\n"));
 
   for (size_t cnt = 1; cnt < data->d_size / sizeof (Elf32_Word); ++cnt)
```

</details>

## Item 11: `969d9c6975`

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

## Item 12: `a75a10700d`

- Case: imagemagick/CVE-2017-12877 (CWE-416), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12877)
- Project tests with this patch: 79 of 86 pass, 7 fail (no worse than with the developers' fix)

**The model's patch**

```diff
--- a/coders/mat.c
+++ b/coders/mat.c
@@ -1327,6 +1327,10 @@
 END_OF_READING:
   if (clone_info)
     clone_info=DestroyImageInfo(clone_info);
+
+  if (image==NULL)
+    ThrowReaderException(CorruptImageError,"ImproperImageHeader")
+
   CloseBlob(image);
 
 
@@ -1370,11 +1374,6 @@
     clone_info = NULL;
   }
   if (logging) (void)LogMagickEvent(CoderEvent,GetMagickModule(),"return");
-  if (image==NULL)
-    ThrowReaderException(CorruptImageError,"ImproperImageHeader")
-  else
-    if ((image != image2) && (image2 != (Image *) NULL))
-      image2=DestroyImage(image2);
   return (image);
 }
 

\ No newline at end of file
```

<details><summary>Original vulnerable code around the change</summary>

```c
 1302      }
 1303      if ((image2!=NULL) && (image2!=image))   /* Does shadow temporary decompressed image exist? */
 1304        {
 1305  /*  CloseBlob(image2); */
 1306          DeleteImageFromList(&image2);
 1307          if(clone_info)
 1308          {
 1309            if(clone_info->file)
 1310            {
 1311              fclose(clone_info->file);
 1312              clone_info->file = NULL;
 1313              (void) remove_utf8(clone_info->filename);
 1314            }
 1315          }
 1316          }
 1317  
 1318      if (quantum_info != (QuantumInfo *) NULL)
 1319        quantum_info=DestroyQuantumInfo(quantum_info);
 1320      if (clone_info)
 1321        clone_info=DestroyImageInfo(clone_info);
 1322    }
 1323  
 1324    RelinquishMagickMemory(BImgBuff);
 1325    if (quantum_info != (QuantumInfo *) NULL)
 1326      quantum_info=DestroyQuantumInfo(quantum_info);
 1327  END_OF_READING:
 1328    if (clone_info)
 1329      clone_info=DestroyImageInfo(clone_info);
 1330    CloseBlob(image);
 1331  
 1332  
 1333    {
 1334      Image *p;
 1335      ssize_t scene=0;
 1336  
 1337      /*
 1338        Rewind list, removing any empty images while rewinding.
 1339      */
 1340      p=image;
 1341      image=NULL;
 1342      while (p != (Image *) NULL)
 1343        {
 1344          Image *tmp=p;
 1345          if ((p->rows == 0) || (p->columns == 0)) {
 1346            p=p->previous;
 1347            DeleteImageFromList(&tmp);
 1348          } else {
 1349            image=p;
 1350            p=p->previous;
 1351          }
 1352        }
 1353  
 1354      /*
 1355        Fix scene numbers
 1356      */
 1357      for (p=image; p != (Image *) NULL; p=p->next)
 1358        p->scene=scene++;
 1359    }
 1360  
 1361    if(clone_info != NULL)  /* cleanup garbage file from compression */
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/imagemagick/CVE-2017-12877/CVE-2017-12877_CWE-416_mat.c_OLD.c	2025-10-13 01:36:55.050452040 +0000
+++ /SoK-main/Vul4C-Benchmark/imagemagick/CVE-2017-12877/CVE-2017-12877_CWE-416_mat.c_NEW.c	2025-10-13 01:36:55.050452040 +0000
@@ -1322,8 +1322,6 @@
   if (quantum_info != (QuantumInfo *) NULL)
     quantum_info=DestroyQuantumInfo(quantum_info);
 END_OF_READING:
-  if (clone_info)
-    clone_info=DestroyImageInfo(clone_info);
   CloseBlob(image);
 
 
@@ -1341,6 +1339,8 @@
         Image *tmp=p;
         if ((p->rows == 0) || (p->columns == 0)) {
           p=p->previous;
+          if (tmp == image2)
+            image2=(Image *) NULL;
           DeleteImageFromList(&tmp);
         } else {
           image=p;
```

</details>

## Item 13: `b8a2959c1e`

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

## Item 14: `c86b44f0ae`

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

## Item 15: `cc91dbeddd`

- Case: libming/CVE-2016-9264 (CWE-119), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-9264)
- Project tests with this patch: 38 of 38 pass, 0 fail

**The model's patch**

```diff
--- a/util/listmp3.c
+++ b/util/listmp3.c
@@ -159,6 +159,9 @@
     else
       frameLen = 72 * bitrate * 1000 / samplerate + padding;
 
+    if(frameLen < 4 || frameLen > 1000000)
+      error("invalid frame length");
+
     printf("frame %i: MP%i layer %i, %i Hz, %ikbps, %s, length=%i, protect %s\n",
 	   numFrames, version, layer, samplerate, bitrate,
 	   (channels==2) ? "stereo" : "mono", frameLen,
```

<details><summary>Original vulnerable code around the change</summary>

```c
  134  	bitrate = mp1l2_bitrate_table[bitrate_idx];
  135  
  136        else if(layer == 3)
  137  	bitrate = mp1l3_bitrate_table[bitrate_idx];
  138      }
  139      else
  140      {
  141        if(version == 2)
  142  	samplerate = mp2_samplerate_table[samplerate_idx];
  143        else
  144  	samplerate = mp25_samplerate_table[samplerate_idx];
  145  
  146        if(layer == 1)
  147  	bitrate = mp2l1_bitrate_table[bitrate_idx];
  148        else
  149  	bitrate = mp2l23_bitrate_table[bitrate_idx];
  150      }
  151  
  152      padding = (flags & MP3_PADDING) ? 1 : 0;
  153  
  154      if(layer == 1)
  155        padding <<= 2;
  156  
  157      if(version == 1)
  158        frameLen = 144 * bitrate * 1000 / samplerate + padding;
  159      else
  160        frameLen = 72 * bitrate * 1000 / samplerate + padding;
  161  
  162      printf("frame %i: MP%i layer %i, %i Hz, %ikbps, %s, length=%i, protect %s\n",
  163  	   numFrames, version, layer, samplerate, bitrate,
  164  	   (channels==2) ? "stereo" : "mono", frameLen,
  165  	   (flags&MP3_PROTECT) ? "on" : "off");
  166  
  167      skipBytes(f, frameLen-4);
  168    }
  169  
  170    putchar('\n');
  171  
  172    length = numFrames*(samplerate > 3200 ? 1152 : 576)/samplerate;
  173  
  174    printf("Number of frames: %i\n", numFrames);
  175    printf("Average bitrate: %i\n", bitrateSum/numFrames);
  176    printf("Length: %i:%02i\n", length/60, length%60);
  177  }
  178  
  179  int main(int argc, char *argv[])
  180  {
  181    FILE *f;
  182  
  183    if(argc<1)
  184      error("gimme file name");
  185  
  186    f = fopen(argv[1],"rb");
  187  
  188    if(!f)
  189      error("couldn't open file");
  190  
  191    printMP3Headers(f);
  192  
  193    exit(0);
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/libming/CVE-2016-9264/CVE-2016-9264_CWE-119_listmp3.c_OLD.c	2025-10-13 01:36:56.134450551 +0000
+++ /SoK-main/Vul4C-Benchmark/libming/CVE-2016-9264/CVE-2016-9264_CWE-119_listmp3.c_NEW.c	2025-10-13 01:36:56.134450551 +0000
@@ -39,10 +39,11 @@
 
 #define MP3_SAMPLERATE       0x00000C00
 #define MP3_SAMPLERATE_SHIFT 10
+#define MP3_SAMPLERATE_IDX_MAX 2
 
-int mp1_samplerate_table[] = { 44100, 48000, 32000 };
-int mp2_samplerate_table[] = { 22050, 24000, 16000 }; /* is this right?? */
-int mp25_samplerate_table[] = { 11025, 12000, 8000 }; /* fewer samples?? */
+int mp1_samplerate_table[MP3_SAMPLERATE_IDX_MAX + 1] = { 44100, 48000, 32000 };
+int mp2_samplerate_table[MP3_SAMPLERATE_IDX_MAX + 1] = { 22050, 24000, 16000 }; /* is this right?? */
+int mp25_samplerate_table[MP3_SAMPLERATE_IDX_MAX + 1] = { 11025, 12000, 8000 }; /* fewer samples?? */
 
 #define MP3_PADDING          0x00000200 /* if set, add an extra slot - 4 bytes
 					   for layer 1, 1 byte for 2+3 */
@@ -103,6 +104,10 @@
 
     bitrate_idx = (flags & MP3_BITRATE) >> MP3_BITRATE_SHIFT;
     samplerate_idx = (flags & MP3_SAMPLERATE) >> MP3_SAMPLERATE_SHIFT;
+    if (samplerate_idx < 0 || samplerate_idx > MP3_SAMPLERATE_IDX_MAX)
+    {
+      error("invalid samplerate index");
+    }
 
     channels = ((flags & MP3_CHANNEL) == MP3_CHANNEL_MONO) ? 1 : 2;
```

</details>

## Item 16: `d8aa908ca0`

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
+	  /* If there's anything other than these forms, then we're
+	     probably dealing with a malformed DWARF file.  */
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

## Item 17: `e0b87ecae6`

- Case: imagemagick/CVE-2017-12877 (CWE-416), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12877)
- Project tests with this patch: 79 of 86 pass, 7 fail (no worse than with the developers' fix)

**The model's patch**

```diff
--- a/coders/mat.c
+++ b/coders/mat.c
@@ -1329,46 +1329,6 @@
     clone_info=DestroyImageInfo(clone_info);
   CloseBlob(image);
 
-
-  {
-    Image *p;
-    ssize_t scene=0;
-
-    /*
-      Rewind list, removing any empty images while rewinding.
-    */
-    p=image;
-    image=NULL;
-    while (p != (Image *) NULL)
-      {
-        Image *tmp=p;
-        if ((p->rows == 0) || (p->columns == 0)) {
-          p=p->previous;
-          DeleteImageFromList(&tmp);
-        } else {
-          image=p;
-          p=p->previous;
-        }
-      }
-
-    /*
-      Fix scene numbers
-    */
-    for (p=image; p != (Image *) NULL; p=p->next)
-      p->scene=scene++;
-  }
-
-  if(clone_info != NULL)  /* cleanup garbage file from compression */
-  {
-    if(clone_info->file)
-    {
-      fclose(clone_info->file);
-      clone_info->file = NULL;
-      (void) remove_utf8(clone_info->filename);
-    }
-    DestroyImageInfo(clone_info);
-    clone_info = NULL;
-  }
   if (logging) (void)LogMagickEvent(CoderEvent,GetMagickModule(),"return");
   if (image==NULL)
     ThrowReaderException(CorruptImageError,"ImproperImageHeader")
```

<details><summary>Original vulnerable code around the change</summary>

```c
 1304        {
 1305  /*  CloseBlob(image2); */
 1306          DeleteImageFromList(&image2);
 1307          if(clone_info)
 1308          {
 1309            if(clone_info->file)
 1310            {
 1311              fclose(clone_info->file);
 1312              clone_info->file = NULL;
 1313              (void) remove_utf8(clone_info->filename);
 1314            }
 1315          }
 1316          }
 1317  
 1318      if (quantum_info != (QuantumInfo *) NULL)
 1319        quantum_info=DestroyQuantumInfo(quantum_info);
 1320      if (clone_info)
 1321        clone_info=DestroyImageInfo(clone_info);
 1322    }
 1323  
 1324    RelinquishMagickMemory(BImgBuff);
 1325    if (quantum_info != (QuantumInfo *) NULL)
 1326      quantum_info=DestroyQuantumInfo(quantum_info);
 1327  END_OF_READING:
 1328    if (clone_info)
 1329      clone_info=DestroyImageInfo(clone_info);
 1330    CloseBlob(image);
 1331  
 1332  
 1333    {
 1334      Image *p;
 1335      ssize_t scene=0;
 1336  
 1337      /*
 1338        Rewind list, removing any empty images while rewinding.
 1339      */
 1340      p=image;
 1341      image=NULL;
 1342      while (p != (Image *) NULL)
 1343        {
 1344          Image *tmp=p;
 1345          if ((p->rows == 0) || (p->columns == 0)) {
 1346            p=p->previous;
 1347            DeleteImageFromList(&tmp);
 1348          } else {
 1349            image=p;
 1350            p=p->previous;
 1351          }
 1352        }
 1353  
 1354      /*
 1355        Fix scene numbers
 1356      */
 1357      for (p=image; p != (Image *) NULL; p=p->next)
 1358        p->scene=scene++;
 1359    }
 1360  
 1361    if(clone_info != NULL)  /* cleanup garbage file from compression */
 1362    {
 1363      if(clone_info->file)
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/imagemagick/CVE-2017-12877/CVE-2017-12877_CWE-416_mat.c_OLD.c	2025-10-13 01:36:55.050452040 +0000
+++ /SoK-main/Vul4C-Benchmark/imagemagick/CVE-2017-12877/CVE-2017-12877_CWE-416_mat.c_NEW.c	2025-10-13 01:36:55.050452040 +0000
@@ -1322,8 +1322,6 @@
   if (quantum_info != (QuantumInfo *) NULL)
     quantum_info=DestroyQuantumInfo(quantum_info);
 END_OF_READING:
-  if (clone_info)
-    clone_info=DestroyImageInfo(clone_info);
   CloseBlob(image);
 
 
@@ -1341,6 +1339,8 @@
         Image *tmp=p;
         if ((p->rows == 0) || (p->columns == 0)) {
           p=p->previous;
+          if (tmp == image2)
+            image2=(Image *) NULL;
           DeleteImageFromList(&tmp);
         } else {
           image=p;
```

</details>

## Item 18: `eded0e459f`

- Case: audiofile/CVE-2017-6838 (CWE-190), [description on NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6838)
- Project tests with this patch: 37 of 37 pass, 0 fail

**The model's patch**

```diff
--- a/sfcommands/sfconvert.c
+++ b/sfcommands/sfconvert.c
@@ -323,7 +323,7 @@
 {
 	int frameSize = afGetVirtualFrameSize(infile, trackid, 1);
 
-	const int kBufferFrameCount = 65536;
+	const size_t kBufferFrameCount = 65536;
 	void *buffer = malloc(kBufferFrameCount * frameSize);
 
 	AFframecount totalFrames = afGetFrameCount(infile, AF_DEFAULT_TRACK);
```

<details><summary>Original vulnerable code around the change</summary>

```c
  298  	printf("    alaw    G.711 A-law\n");
  299  	printf("    ima     IMA ADPCM\n");
  300  	printf("    msadpcm MS ADPCM\n");
  301  	printf("    flac    FLAC\n");
  302  	printf("    alac    Apple Lossless Audio Codec\n");
  303  	printf("\n");
  304  }
  305  
  306  void usageerror (void)
  307  {
  308  	printusage();
  309  	exit(EXIT_FAILURE);
  310  }
  311  
  312  void printversion (void)
  313  {
  314  	printf("sfconvert: Audio File Library version %s\n", VERSION);
  315  }
  316  
  317  /*
  318  	Copy audio data from one file to another.  This function
  319  	assumes that the virtual sample formats of the two files
  320  	match.
  321  */
  322  bool copyaudiodata (AFfilehandle infile, AFfilehandle outfile, int trackid)
  323  {
  324  	int frameSize = afGetVirtualFrameSize(infile, trackid, 1);
  325  
  326  	const int kBufferFrameCount = 65536;
  327  	void *buffer = malloc(kBufferFrameCount * frameSize);
  328  
  329  	AFframecount totalFrames = afGetFrameCount(infile, AF_DEFAULT_TRACK);
  330  	AFframecount totalFramesWritten = 0;
  331  
  332  	bool success = true;
  333  
  334  	while (totalFramesWritten < totalFrames)
  335  	{
  336  		AFframecount framesToRead = totalFrames - totalFramesWritten;
  337  		if (framesToRead > kBufferFrameCount)
  338  			framesToRead = kBufferFrameCount;
  339  
  340  		AFframecount framesRead = afReadFrames(infile, trackid, buffer,
  341  			framesToRead);
  342  
  343  		if (framesRead < framesToRead)
  344  		{
  345  			fprintf(stderr, "Bad read of audio track data.\n");
  346  			success = false;
  347  			break;
  348  		}
  349  
  350  		AFframecount framesWritten = afWriteFrames(outfile, trackid, buffer,
  351  			framesRead);
  352  
  353  		if (framesWritten < framesRead)
  354  		{
  355  			fprintf(stderr, "Bad write of audio track data.\n");
  356  			success = false;
  357  			break;
```

</details>

<details><summary>The developers' own fix</summary>

```diff
--- /SoK-main/Vul4C-Benchmark/audiofile/CVE-2017-6838/CVE-2017-6838_CWE-190_sfconvert.c_OLD.c	2025-10-13 01:35:40.666553358 +0000
+++ /SoK-main/Vul4C-Benchmark/audiofile/CVE-2017-6838/CVE-2017-6838_CWE-190_sfconvert.c_NEW.c	2025-10-13 01:35:40.666553358 +0000
@@ -45,6 +45,33 @@
 void usageerror (void);
 bool copyaudiodata (AFfilehandle infile, AFfilehandle outfile, int trackid);
 
+int firstBitSet(int x)
+{
+        int position=0;
+        while (x!=0)
+        {
+                x>>=1;
+                ++position;
+        }
+        return position;
+}
+
+#ifndef __has_builtin
+#define __has_builtin(x) 0
+#endif
+
+int multiplyCheckOverflow(int a, int b, int *result)
+{
+#if (defined __GNUC__ && __GNUC__ >= 5) || ( __clang__ && __has_builtin(__builtin_mul_overflow))
+	return __builtin_mul_overflow(a, b, result);
+#else
+	if (firstBitSet(a)+firstBitSet(b)>31) // int is signed, so we can't use 32 bits
+		return true;
+	*result = a * b;
+	return false;
+#endif
+}
+
 int main (int argc, char **argv)
 {
 	if (argc == 2)
@@ -323,8 +350,11 @@
 {
 	int frameSize = afGetVirtualFrameSize(infile, trackid, 1);
 
-	const int kBufferFrameCount = 65536;
-	void *buffer = malloc(kBufferFrameCount * frameSize);
+	int kBufferFrameCount = 65536;
+	int bufferSize;
+	while (multiplyCheckOverflow(kBufferFrameCount, frameSize, &bufferSize))
+		kBufferFrameCount /= 2;
+	void *buffer = malloc(bufferSize);
 
 	AFframecount totalFrames = afGetFrameCount(infile, AF_DEFAULT_TRACK);
 	AFframecount totalFramesWritten = 0;
```

</details>
