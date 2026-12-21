import React, { useEffect } from 'react';
import { PRIVACY, TERMS } from './content';
import './Legal.css';

const PAGES = { terms: { title: 'Terms of Service', html: TERMS }, privacy: { title: 'Privacy Policy', html: PRIVACY } };

// Terms and Privacy Policy, rendered from docs/legal (static HTML generated at build time, never user content)
const Legal = ({ page }) => {
  const { title, html } = PAGES[page];
  useEffect(() => {
    document.title = `${title} · Shield`;
    window.scrollTo(0, 0);
  }, [title]);
  return <article className="legal" dangerouslySetInnerHTML={{ __html: html }} />;
};

export default Legal;
