import '@testing-library/jest-dom';
import axios from 'axios';

// Unit tests must supply explicit mocks/adapters, never contact a running API.
axios.defaults.adapter = async () => {
  throw new Error('Network disabled in frontend unit tests');
};
