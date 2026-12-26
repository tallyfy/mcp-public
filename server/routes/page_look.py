"""The one look shared by every page this server shows a person (tallyfy/work-queue#5229).

Three pages here are read by people in a browser: the landing page (``/``, ``/info``,
``/welcome`` and ``/about``), the tool list (``/tools``) and the privacy policy
(``/privacy``). Each is one string literal in its own module. They take their values, their
shared rules, their font links and the logo from this module, joined into the literal when the
module loads, so a value is changed here once and every page follows. Each page keeps only the
rules for its own layout, and those read the values below by name.

The values are Tallyfy's foundation, the same as the website's and the account pages': paper,
a lighter sheet, a band, the night green, the ink for headings, labels and links, a softer
reading ink for running text, a quiet edge, a hairline of the ink, and the logo's green, orange
and blue, each with the darker step that text uses. Controls are the app's own, as on the
account pages, so a button keeps the app's 12px corners.

The look is calm and light. Three weights carry all the type, 400, 500 and 600, and nothing is
heavier; headings keep the face's own spacing. No edge or rule is drawn in the full ink at rest: a
card, a panel, a table and the header's foot each have one hairline or no edge, nothing has a box
inside its box, no rule sits under a heading, and a pill marks only a state. A link's underline is
the one line the ink draws at rest; on focus it draws one more, a 2px ring 2px outside the
control.

Words keep 24px from the edge of a box they sit in (16px on a phone), with three exceptions that
the calm ruling sets itself. A table's cells keep 14px above and below and 20px each side; on a
phone, where a table's rows stack, each row keeps that room from its hairlines and its cells sit
8px apart. The state pill keeps 4px by 12px. The screenshot arrows, which show the sheet behind
them only on hover, keep 12px by 20px.

The tests in tests/unit/server/routes/test_page_look.py read the rendered pages as each deployment
serves them. Each guard there is a closed list for the spellings it reads: the elements, the
attribute names, the properties, the style attributes, the weights, the selectors that may set the
full ink, and the colors a line, a ground or a fill may take. What a guard reads and finds off its
list fails, and a value it reads but cannot resolve fails too, where its code says so. The other
checks are tripwires for the spellings their planted cases list. What follows is known to pass the
tests. No test reads a value a script sets; a color inside a url() image; text decoration, such as
a link's underline, which is drawn in the ink by design; which of two rules wins on one element, or
whether a media query applies, since each rule is judged on its own; a letter-spacing computed by
calc(), min(), max() or clamp(); which token a font size, a corner or a line width names; the space
between and inside boxes; a rule set off by a brace inside a quoted string, which the rule pattern
cannot split; the value of a property no guard names, such as font-family, transform or display;
the value of an attribute other than style; a selector, an at-rule or a keyword written with CSS
escapes, which the guards compare as plain text; a heading reached only through a selector function
such as :is() or :where(); or markup that Python's HTML parser splits differently from a browser,
beyond the two empty comments a test fails.

Fonts come from one place. Inter, the body face, is the shared copy at
``tallyfy.com/fonts/v1/``, and that host answers with ``Access-Control-Allow-Origin: *``, which
a font loaded from another site needs. The page declares Inter's two latin faces itself, upright
and italic, the same declarations the shared ``inter.css`` holds for those files, rather than
linking the stylesheet.
A linked stylesheet blocks drawing until it arrives, so a slow tallyfy.com would leave these
pages blank, and whoever could publish that one file could restyle them; no
Content-Security-Policy limits that, because neither this server nor the edge in front of it
sets one (read on 2026-11-15). Declared here, only font files are fetched, drawing waits for them
no longer than the short block period of ``font-display: swap``, and if they never arrive the
text stays in the system face.
The preload starts the upright file's fetch early and blocks nothing; the italic file is not
preloaded, because only one page sets two italic words.

Inter Tight, the heading face, comes from the same host: ``HEADING_FONT_URL`` names its upright
latin file, and the page declares it itself, as it does Inter's. It is not preloaded, so a heading
can show in Inter for a moment before its own face arrives. It has no italic, because no heading is
set in italics. If the constant is ever emptied, no heading font file is fetched and headings fall
back to Inter at the same weight and tracking.

Nothing in this module may hold an upper-case name in braces, such as a word like ENDPOINT
wrapped in curly braces. The landing page tests discover the template's placeholders with that
pattern, and every one they find must be substituted.
"""

# Inter Tight's upright latin file, from the shared copy at tallyfy.com/fonts/v1/; see above.
HEADING_FONT_URL = "https://tallyfy.com/fonts/v1/inter-tight-latin-wght-normal.woff2"

# Inter's latin files, upright and italic, from the shared copy at tallyfy.com/fonts/v1/. The
# shared stylesheet names the family "Inter", and so does BODY_FONT_FACE below.
INTER_FILE_URL = "https://tallyfy.com/fonts/v1/inter-latin-wght-normal.woff2"
INTER_ITALIC_FILE_URL = "https://tallyfy.com/fonts/v1/inter-latin-wght-italic.woff2"

# The colors, font sizes, font weights, corners and lines the pages use, the measures their text
# runs to, and their side margin. The shared rules below and each page's own rules name these by
# token rather than writing a color, a font size, a font weight, a corner radius or the width of a
# line (a border, an outline, its offset or a ring) directly. The page tests in
# tests/unit/server/routes/test_page_look.py are a tripwire for these in each rendered page's style
# element, for the spellings their planted cases list, and allow a page the style attributes they
# list and no others. A radius
# or a width of 0 takes a corner or a line away and is not a value. Line heights, the space between
# things and the sizes of boxes belong to each page's layout and stay with it. Read on 2026-11-17,
# the pages' margins, paddings and gaps are the steps 4, 8, 12, 16, 24, 32, 48, 64, 96 and 128px,
# except: the side margin on a phone (20px), 20px below a section heading, 14px and 20px inside a
# table's cells and 14px round a stacked phone row, 20px each side of the screenshot arrows, and a
# list's 1.25em indent. No test checks the spacing.
TOKENS = """
        :root {
            /* paper and ink */
            --paper: #f3eee2;
            --sheet: #fbf8f1;
            --band: #e9e1cf;
            --night: #16342a;
            --cream: #f6f0e2;
            --ink: #18241d;           /* headings, labels, controls, bold, links */
            --ink-text: #2a362f;      /* running text: paragraphs, list items, table cells */
            --ink-soft: #4b5750;      /* secondary text */
            --edge: #857d6c;          /* the quiet edge of a control at rest, and the scrollbar's thumb */
            --hair: rgb(24 36 29 / 0.16);  /* the one edge of a card, a panel, a table or the header's foot */
            /* the paper grain: fine and still, drawn once into a 220px tile (the website's own) */
            --grain: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='220' height='220'%3E%3Cfilter id='g'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.86' numOctaves='2' stitchTiles='stitch'/%3E%3CfeColorMatrix values='0 0 0 0 .36 0 0 0 0 .30 0 0 0 0 .2 0 0 0 1.1 -.52'/%3E%3C/filter%3E%3Crect width='220' height='220' filter='url(%23g)' opacity='.34'/%3E%3C/svg%3E");

            /* three spot inks: a fill, the step text uses, and a tint */
            --green: #3fb65b;
            --green-text: #1b7037;
            --green-tint: #e2efdc;
            --orange: #ee7616;
            --orange-text: #a8470b;
            --orange-tint: #f8e2cd;
            --blue: #2e5c9b;
            --blue-text: #2a5591;
            --blue-tint: #dfe6ee;

            /* the logo: its three marks are the spot inks; its word keeps the logo's own grey */
            --wordmark: #202934;
            --logo-height: 34px;
            --logo-height-phone: 28px;

            /* type: three weights carry everything, and nothing is set heavier than 600 */
            --body: Inter, -apple-system, system-ui, 'Segoe UI', Roboto, sans-serif;
            --heading: 'Inter Tight', Inter, -apple-system, system-ui, 'Segoe UI', Roboto, sans-serif;
            --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
            --regular-weight: 400;    /* reading */
            --medium-weight: 500;     /* labels and controls */
            --strong-weight: 600;     /* headings, bold, table heads */
            --heading-tracking: 0em;  /* the face's own spacing, on every heading */
            --label-tracking: 0.12em;
            --title-size: 48px;
            --title-line: 1.26;
            --title-size-phone: 32px;
            --section-size: 24px;
            --section-line: 1.44;
            --section-size-phone: 21px;
            --subhead-line: 1.48;
            --lead-size: 19px;
            --lead-size-phone: 17px;
            --text-size: 16px;
            --text-line: 1.65;
            --small-size: 14px;
            --tiny-size: 13px;
            --label-size: 11.5px;
            --mono-size: 13px;
            --code-size: 0.86em;
            --endpoint-size: 16px;
            --arrow-size: 18px;

            /* the measure: 16px text runs 41rem, at most 90 characters a line, and a heading's
               column is the same, so a paragraph keeps its heading's left edge and width. Text of
               14px and 13px runs 36rem for the same count. Code, cards and pictures may take 48rem,
               and a page of tables 52rem, which keeps its widest cell under 90 characters */
            --measure-text: 41rem;
            --measure-small: 36rem;
            --measure: 48rem;
            --measure-table: 52rem;

            /* the side margin: 48px from 1024px wide, then 32px, then 20px on a phone */
            --side: 48px;
            --side-tablet: 32px;
            --side-phone: 20px;

            /* corners and lines */
            --radius-control: 12px;
            --radius-panel: 12px;
            --radius-box: 8px;
            --radius-inline: 3px;
            --radius-thumb: 4px;
            --radius-pill: 999px;
            --radius-round: 50%;
            --line: 1px;
            --underline-hover: 2px;
            --ring: 2px;
            --ring-offset: 2px;
        }
"""

# The rules every page shares: the paper, type, links, focus, code, the masthead, pills, notes,
# tables, the footer row and the side margin. A page's own layout rules follow these in its
# template.
SHARED_CSS = """
        * { margin: 0; padding: 0; box-sizing: border-box; }
        html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
        body {
            font-family: var(--body);
            font-size: var(--text-size);
            line-height: var(--text-line);
            font-weight: var(--regular-weight);
            color: var(--ink-text);
            overflow-wrap: break-word;
            background-color: var(--paper);
            background-image: var(--grain);
            -webkit-font-smoothing: antialiased;
            -moz-osx-font-smoothing: grayscale;
        }
        ::selection { background: var(--orange-tint); color: var(--ink); }
        /* headings: 600 at the face's own spacing; pretty, so a heading of up to three lines fills
           its lines and leaves no word alone on the last */
        h1, h2, h3, h4 {
            font-family: var(--heading);
            font-weight: var(--strong-weight);
            letter-spacing: var(--heading-tracking);
            color: var(--ink);
            text-wrap: pretty;
        }
        h1 { font-size: var(--title-size); line-height: var(--title-line); }
        h2 { font-size: var(--section-size); line-height: var(--section-line); }
        h3, h4 { line-height: var(--subhead-line); }
        strong { font-weight: var(--strong-weight); color: var(--ink); }
        a {
            color: var(--ink);
            text-decoration: underline;
            text-decoration-color: var(--ink);
            text-decoration-thickness: var(--line);
            text-underline-offset: 0.24em;
        }
        a:hover { text-decoration-color: var(--orange); text-decoration-thickness: var(--underline-hover); }
        /* focus is one line on every control: a 2px ink ring, 2px outside it */
        :focus-visible { outline: var(--ring) solid var(--ink); outline-offset: var(--ring-offset); }
        a:focus-visible { border-radius: var(--radius-inline); }
        /* code in running text has no ground of its own, so a view keeps the band for one thing */
        code { font-family: var(--mono); font-size: var(--code-size); color: var(--ink); }
        pre {
            font-family: var(--mono);
            font-size: var(--mono-size);
            line-height: 1.6;
            color: var(--ink);
            background: var(--band);
            border-radius: var(--radius-box);
            padding: 24px;
            overflow-x: auto;
            margin-bottom: 16px;
        }
        pre code { font-size: inherit; }

        /* the masthead: the wordmark as the website's header draws it, over a hairline */
        header {
            display: flex;
            align-items: center;
            gap: 24px;
            padding-bottom: 24px;
            border-bottom: var(--line) solid var(--hair);
            margin-bottom: 48px;
        }
        .logo { display: block; flex: none; height: var(--logo-height); width: auto; }
        .logo__word { fill: var(--wordmark); }
        .logo__orange { fill: var(--orange); }
        .logo__blue { fill: var(--blue); }
        .logo__green { fill: var(--green); }
        header .brand {
            font-size: var(--small-size);
            line-height: 1.35;
            font-weight: var(--strong-weight);
            color: var(--ink);
            padding-left: 24px;
            border-left: var(--line) solid var(--hair);
        }
        header .brand span { color: var(--ink-soft); font-weight: var(--regular-weight); }

        /* a pill marks a state; the other words in the row stay plain words and plain links */
        .badge {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            font-size: var(--tiny-size);
            line-height: 1.5;
            font-weight: var(--regular-weight);
            color: var(--ink-soft);
        }
        a.badge { color: var(--ink); }
        .badge:has(.dot) {
            padding: 4px 12px;
            border-radius: var(--radius-pill);
            background: var(--band);
            color: var(--ink);
            font-weight: var(--medium-weight);
        }
        .badge .dot { width: 8px; height: 8px; border-radius: var(--radius-round); background: var(--green); box-shadow: 0 0 0 var(--line) var(--green-text); }

        /* a note that informs: the blue tint as its ground, no edge, words 24px in */
        .gcp-banner, .note {
            background: var(--blue-tint);
            border-radius: var(--radius-box);
            font-size: var(--small-size);
            line-height: 1.6;
            padding: 24px;
        }

        /* a table is one sheet with one hairline edge, its rows parted by hairlines and its head a
           quiet row over its columns; every cell keeps its words 14px from its top and bottom and
           20px from its sides */
        table {
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            background: var(--sheet);
            border: var(--line) solid var(--hair);
            border-radius: var(--radius-box);
        }
        th, td { text-align: left; vertical-align: top; padding: 14px 20px; border-bottom: var(--line) solid var(--hair); }
        th { font-weight: var(--strong-weight); color: var(--ink); }
        tbody tr:last-child td { border-bottom: 0; }

        /* the row of links at the foot, under a hairline */
        .footer-links {
            display: flex;
            flex-wrap: wrap;
            gap: 12px 24px;
            margin-top: 64px;
            padding-top: 24px;
            border-top: var(--line) solid var(--hair);
            font-size: var(--small-size);
        }

        /* the side margin: 48px from 1024px wide, 32px from 640px, 20px on a phone */
        @media (max-width: 1023px) { :root { --side: var(--side-tablet); } }
        @media (max-width: 639px) {
            :root { --side: var(--side-phone); }
            h1 { font-size: var(--title-size-phone); }
            h2 { font-size: var(--section-size-phone); }
            .logo { height: var(--logo-height-phone); }
            /* the byline goes under the logo, where it fits on one line */
            header { flex-wrap: wrap; gap: 8px 12px; margin-bottom: 32px; padding-bottom: 16px; }
            header .brand { flex-basis: 100%; padding-left: 0; border-left: 0; }
            pre, .gcp-banner, .note { padding: 16px; }
        }
"""

# The Tallyfy logo, the same eleven paths as the website's header and the account pages. Its
# colors come from the tokens above, through its class names.
LOGO_SVG = '<svg class="logo" viewBox="0 0 2432 768" role="img" aria-label="Tallyfy"><path class="logo__orange" d="M273.77 409.193l-96.574 1.049-100.773-81.877c-9.448-7.349-7.349-10.497 4.199-8.398l173.204 45.138 19.945 44.088z"/><path class="logo__blue" d="M310.51 483.723l-36.74-74.53-96.574 1.049-138.563 2.099c-11.546 0-12.597 4.199-2.099 8.398l243.535 108.121 163.756 225.689-133.314-270.827z"/><path class="logo__green" d="M444.874 755.6v0 0z"/><path class="logo__green" d="M902.551 72.234l-153.259-59.834-314.915 399.943-215.192-139.612c-9.448-6.298-13.646-3.149-8.398 7.348l62.983 129.115 36.74 74.53 133.314 271.877 83.978-180.551 231.988-495.466h140.663c11.546 0 12.597-3.149 2.099-7.349z"/><path class="logo__word" d="M1042.162 593.943c-12.597 0-22.044-4.199-29.392-11.546-6.298-7.348-10.497-17.846-10.497-31.492v-271.877h-88.177c-10.497 0-17.846-3.149-24.143-9.448-5.249-6.298-8.398-14.696-8.398-25.193 0-11.546 3.149-19.945 8.398-25.193 5.248-6.298 13.646-8.398 24.143-8.398h254.032c10.497 0 17.846 3.149 24.143 8.398 5.249 6.298 8.398 14.696 8.398 25.193s-3.149 18.895-8.398 25.193c-5.249 6.298-13.646 9.448-24.143 9.448h-88.177v272.927c0 13.646-3.149 24.143-9.448 31.492s-15.745 10.497-28.342 10.497z"/><path class="logo__word" d="M1229.013 593.943c-17.845 0-33.591-4.199-48.286-11.546s-25.193-17.846-33.591-30.442c-8.398-12.597-11.546-27.293-11.546-44.088 0-18.895 4.199-34.64 13.646-46.188s24.143-18.895 45.138-24.143c20.994-5.249 48.286-7.349 82.928-7.349h17.846v41.989h-17.846c-16.795 0-30.442 1.049-40.94 3.149s-17.845 5.249-22.044 9.448c-4.199 4.199-6.298 11.546-6.298 18.895 0 10.497 3.149 17.845 9.448 25.193 6.298 6.298 15.745 9.448 28.342 9.448 9.448 0 17.846-2.099 25.193-7.349s13.646-11.546 17.846-19.945c4.199-8.398 6.298-17.845 6.298-28.342v-61.933c0-15.746-3.149-27.292-10.497-33.591-6.298-6.298-17.846-9.448-33.591-9.448-9.448 0-18.895 1.049-29.392 3.149s-22.044 6.298-34.64 11.546c-7.349 3.149-13.646 4.199-19.945 2.099-5.248-2.099-10.497-5.249-12.597-10.497-3.149-5.249-4.199-10.497-4.199-16.796s2.099-12.597 5.248-17.845c3.149-6.298 8.398-10.497 16.795-13.646 15.745-6.298 30.442-11.546 44.088-13.646s26.243-4.199 37.789-4.199c25.193 0 46.188 4.199 62.983 12.597s28.342 19.945 36.74 36.74c8.398 16.796 12.597 37.79 12.597 64.033v120.718c0 13.646-3.149 23.094-9.448 30.442s-14.696 10.497-26.243 10.497c-11.546 0-19.945-3.149-26.243-10.497s-9.448-17.846-9.448-30.442v-3.149c-2.099 7.349-3.149 10.497-9.448 17.846-6.298 8.398-14.696 15.745-25.193 19.945-7.349 5.249-18.895 7.348-31.492 7.348z"/><path class="logo__word" d="M1478.846 213.946c-2.099-2.099-5.249-4.199-8.398-6.298-5.249-3.149-11.546-4.199-18.895-4.199-12.597 0-22.044 3.149-28.342 10.497s-9.448 16.796-9.448 30.442v307.567c0 13.646 3.149 24.143 9.448 31.492s15.745 10.497 28.342 10.497c7.349 0 13.646-1.049 18.895-4.199 3.149-2.099 6.298-4.199 8.398-6.298 6.298-7.348 9.448-16.795 9.448-31.492v-306.517c0-13.646-3.149-24.143-9.448-31.492z"/><path class="logo__word" d="M1592.215 213.946c-2.099-2.099-5.249-4.199-8.398-6.298-5.249-3.149-11.546-4.199-18.895-4.199-12.597 0-22.044 3.149-28.342 10.497s-9.448 16.796-9.448 30.442v307.567c0 13.646 3.149 24.143 9.448 31.492s15.745 10.497 28.342 10.497c7.349 0 13.646-1.049 18.895-4.199 3.149-2.099 6.298-4.199 8.398-6.298 6.298-7.348 9.448-16.795 9.448-31.492v-306.517c0-13.646-3.149-24.143-9.448-31.492z"/><path class="logo__word" d="M1723.429 689.468c-9.448 0-16.795-2.099-23.094-7.348s-9.448-11.546-10.497-19.945c-1.049-8.398 0-16.796 4.199-25.193l28.343-62.983-86.077-202.595c-3.149-9.448-4.199-17.845-3.149-26.243s5.249-14.696 11.546-18.895c6.298-5.248 15.746-7.349 27.292-7.349 9.448 0 16.795 2.099 23.094 6.298s11.546 12.597 15.745 25.193l53.535 139.613 55.635-140.663c5.249-12.597 10.497-20.994 16.795-25.193s14.696-6.298 25.193-6.298c9.448 0 16.795 2.099 22.044 7.349s8.398 11.546 10.497 18.895c1.049 8.398 0 16.796-4.199 26.243l-123.866 286.573c-5.249 12.597-11.546 19.945-17.845 25.193-7.349 5.249-15.746 7.349-25.193 7.349z"/><path class="logo__word" d="M2231.493 689.468c-9.448 0-16.795-2.099-23.094-7.348s-9.448-11.546-10.497-19.945c-1.049-8.398 0-16.796 4.199-25.193l28.343-62.983-86.077-201.546c-3.149-9.448-4.199-17.846-3.149-26.243s5.249-14.696 11.546-18.895c6.298-5.248 15.745-7.349 27.292-7.349 9.448 0 16.796 2.099 23.094 6.298s11.546 12.597 15.745 25.193l53.535 139.612 55.635-140.662c5.249-12.597 10.497-20.994 16.795-25.193s14.696-6.298 25.193-6.298c9.448 0 16.796 2.099 22.044 7.349s8.398 11.546 10.497 18.895c1.049 8.398 0 16.796-4.199 26.243l-123.866 286.574c-5.249 12.597-11.546 19.945-17.845 25.193-7.349 4.199-15.745 6.298-25.193 6.298z"/><path class="logo__word" d="M2000.554 593.943c-13.646 0-24.143-3.149-31.492-10.497s-10.497-17.846-10.497-30.442v-166.905h-19.945c-10.497 0-18.895-3.149-24.143-8.398s-8.398-12.597-8.398-22.044c0-10.497 3.149-17.845 8.398-23.094s13.646-7.348 24.143-7.348h19.945c0-38.84 9.448-61.933 29.392-80.828s49.337-30.442 88.177-34.64l17.845-2.099c9.448-1.049 17.845 1.049 23.094 4.199s9.448 8.398 11.546 13.646c2.099 5.248 2.099 11.546 1.049 17.845s-3.149 11.546-7.348 15.745c-4.199 4.199-9.448 7.349-15.746 7.349l-7.348 1.049c-19.945 1.049-34.64 6.298-43.038 13.646s-12.597 19.945-12.597 35.691v9.448h39.889c10.497 0 18.895 2.099 24.143 7.349s8.398 12.597 8.398 23.094c0 9.448-3.149 16.796-8.398 22.044s-13.646 8.398-24.143 8.398h-39.889v166.905c-1.049 26.243-14.696 39.889-43.038 39.889z"/></svg>'


# Inter's two latin faces, upright and italic, word for word the declarations the shared inter.css
# gives these files, so the page needs only the font files and never the stylesheet. The range
# covers each character the pages' text uses except the two arrows, which fall back to the system
# face (read on 2026-11-17 over each render the page tests read). A browser fetches the italic file
# only for a page that sets italic text (on 2026-11-17, /privacy alone, two short phrases); without
# it that text would be the upright face slanted, not Inter's italic.
_LATIN_RANGE = (
    "U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, "
    "U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD"
)


def _inter_face(style: str, url: str) -> str:
    return (
        f"        @font-face {{ font-family: 'Inter'; font-style: {style}; font-weight: 100 900; "
        f"font-display: swap; src: url('{url}') format('woff2'); unicode-range: {_LATIN_RANGE}; }}\n"
    )


BODY_FONT_FACE = _inter_face("normal", INTER_FILE_URL) + _inter_face("italic", INTER_ITALIC_FILE_URL)


def font_links() -> str:
    """The preload for Inter's upright latin file, for a page's head.

    It starts the font fetch while the head is still being read, so the text spends less time in
    the system face. A preload never blocks drawing. There is no stylesheet link: the faces are
    declared in the page's own style (BODY_FONT_FACE).
    """
    return f'<link rel="preload" href="{INTER_FILE_URL}" as="font" type="font/woff2" crossorigin>'


def heading_font_face() -> str:
    """The heading face's declaration, or nothing when HEADING_FONT_URL is empty."""
    if not HEADING_FONT_URL:
        return ""
    return (
        "        @font-face { font-family: 'Inter Tight'; font-style: normal; "
        "font-weight: 100 900; font-display: swap; "
        f"src: url('{HEADING_FONT_URL}') format('woff2'); }}\n"
    )


def page_style() -> str:
    """Everything a page's style element starts with: the values, the faces, the shared rules."""
    return TOKENS + BODY_FONT_FACE + heading_font_face() + SHARED_CSS
