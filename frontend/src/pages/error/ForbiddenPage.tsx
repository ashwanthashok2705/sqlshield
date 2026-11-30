/**
 * 403 Forbidden Page
 */

import React from 'react';
import { ForbiddenCard } from '../../components/common/ForbiddenCard';

export const ForbiddenPage: React.FC = () => {
  return (
    <div data-testid="forbidden-page">
      <ForbiddenCard />
    </div>
  );
};

export default ForbiddenPage;
